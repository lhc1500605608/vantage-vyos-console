// Package httpapi is the HTTP shell of vantage-api: security headers, cookie sessions,
// CSRF/origin enforcement, RBAC helpers, core auth/admin/vault routes and static SPA hosting.
// Sibling modules register their own handlers on the shared mux.
package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"vantage/internal/auth"
	"vantage/internal/config"
	"vantage/internal/model"
	"vantage/internal/store"
)

const maxJSONBody = 1 << 20 // 1 MiB, matching express.json({ limit: '1mb' })

// img-src also allows http(s) so admins can set external wallpaper URLs; image
// bytes are rendered by the browser and are never fetched by the API server.
const contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https: http:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"

type ctxKey int

const (
	userKey ctxKey = iota
	tokenKey
	serverKey
	apiKeyKey
)

// Server wires the store, core services and the shared mux. Other modules may use Config, Store,
// Auth, MFA, WebAuthn, Vault, Trail and Users, and register handlers with Mux()/Handle().
type Server struct {
	Config   *config.Config
	Store    *store.Store
	Auth     *auth.Service
	MFA      *auth.MFAService
	WebAuthn *auth.WebAuthnService
	Vault    *auth.Vault
	Trail    *store.AuditTrail
	Users    *auth.UserService
	APIKeys  *auth.APIKeyService

	// SecretUsage reports the Compose stacks referencing a vault secret. Integrators assign
	// StacksService.NamesUsingSecret here; nil means no references.
	SecretUsage func(name string) []string

	// ClientDirectory lists discovered LAN clients for modules that bind to them (Wake-on-LAN
	// targets). router.Register assigns it; nil means the directory is unavailable.
	ClientDirectory ClientDirectoryFunc

	mux *http.ServeMux

	sourceAccountThrottle *auth.LoginThrottle
	ipFailureThrottle     *auth.LoginThrottle
	accountThrottle       *auth.LoginThrottle
	loginGate             *auth.LoginRateGate
	securityLogGate       *auth.LoginRateGate
	apiKeyThrottle        *auth.LoginThrottle

	oidc *oidcRuntime
}

// Open opens the database, enforces mode separation, seeds users and builds all core services.
func Open(cfg *config.Config) (*Server, error) {
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return nil, err
	}
	migrated, err := st.PrepareDatabaseMode(cfg.Mode)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	if migrated {
		fmt.Fprintln(os.Stderr, "[vantage] 检测到数据库从演示模式切换为实时模式：已清除合成流量、演示审计与变更历史。")
	}
	if err := auth.SeedUsers(st, cfg, migrated); err != nil {
		_ = st.Close()
		return nil, err
	}
	store.SecureDatabaseFiles(cfg.DBPath)
	srv, err := Build(cfg, st)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	return srv, nil
}

// Build constructs the server around an already opened store (mode/seed handled by the caller).
func Build(cfg *config.Config, st *store.Store) (*Server, error) {
	authSvc := auth.NewService(st, cfg)
	mfaSvc, err := auth.NewMFA(st, cfg)
	if err != nil {
		return nil, err
	}
	waSvc, err := auth.NewWebAuthn(st, cfg)
	if err != nil {
		return nil, err
	}
	vault, err := auth.NewVault(st, cfg)
	if err != nil {
		return nil, err
	}
	apiKeySvc, err := auth.NewAPIKeyService(st)
	if err != nil {
		return nil, err
	}
	s := &Server{
		Config:                cfg,
		Store:                 st,
		Auth:                  authSvc,
		MFA:                   mfaSvc,
		WebAuthn:              waSvc,
		Vault:                 vault,
		Trail:                 store.NewAuditTrail(st.DB()),
		Users:                 auth.NewUserService(st),
		APIKeys:               apiKeySvc,
		mux:                   http.NewServeMux(),
		sourceAccountThrottle: auth.NewLoginThrottle(5, 15*60*1000, 5000),
		ipFailureThrottle:     auth.NewLoginThrottle(20, 15*60*1000, 5000),
		accountThrottle:       auth.NewLoginThrottle(20, 15*60*1000, 5000),
		loginGate:             auth.NewLoginRateGate(30, 60_000, 10000, "LOGIN_RATE_LIMITED", "登录请求过于频繁，请稍后重试。"),
		securityLogGate:       auth.NewLoginRateGate(5, 60_000, 5000, "SECURITY_LOG_LIMITED", "安全日志过于频繁。"),
		apiKeyThrottle:        auth.NewLoginThrottle(20, 60_000, 5000),
	}
	now := time.Now().UnixMilli()
	_, _ = mfaSvc.CleanupExpired(now)
	_ = waSvc.Cleanup(now)
	if cfg.AuditRetentionDays > 0 && cfg.AuditMaxRows > 0 {
		_, _ = store.PruneAuditLog(st.DB(), cfg.AuditRetentionDays, cfg.AuditMaxRows)
	}
	if err := s.initOIDC(); err != nil {
		return nil, err
	}
	s.registerCoreRoutes()
	s.registerAPIKeyRoutes()
	s.registerSessionRoutes()
	return s, nil
}

// Close releases the SQLite handle.
func (s *Server) Close() error {
	if s.Store != nil {
		store.SecureDatabaseFiles(s.Config.DBPath)
		return s.Store.Close()
	}
	return nil
}

// Mux exposes the shared route table. Register Go 1.22 patterns such as "GET /api/overview".
func (s *Server) Mux() *http.ServeMux { return s.mux }

func (s *Server) Handle(pattern string, h http.Handler)         { s.mux.Handle(pattern, h) }
func (s *Server) HandleFunc(pattern string, h http.HandlerFunc) { s.mux.HandleFunc(pattern, h) }

func (s *Server) AuditTrail() *store.AuditTrail { return s.Trail }

// Audit logs a successful action by the request's current user.
func (s *Server) Audit(r *http.Request, action, target, detail string) {
	s.AuditResult(r, action, target, detail, "success")
}

// AuditResult logs an action by the request's current user with an explicit result.
func (s *Server) AuditResult(r *http.Request, action, target, detail, result string) {
	user := UserFromRequest(r)
	actorName := "匿名请求"
	var actorID *int64
	if user != nil {
		actorName = user.DisplayName
		id := user.ID
		actorID = &id
	}
	_ = s.Trail.Log(store.AuditEntry{
		ActorID:   actorID,
		ActorName: actorName,
		Action:    action,
		Target:    target,
		Detail:    detail,
		Result:    result,
		IP:        RequestIP(r, s.Config.TrustProxy),
	})
}

// UserFromRequest returns the session user resolved by the outer middleware (nil when anonymous).
func UserFromRequest(r *http.Request) *model.SessionUser {
	user, _ := r.Context().Value(userKey).(*model.SessionUser)
	return user
}

func sessionTokenFromRequest(r *http.Request) string {
	token, _ := r.Context().Value(tokenKey).(string)
	return token
}

func (s *Server) withUser(r *http.Request, user *model.SessionUser, token string) *http.Request {
	ctx := context.WithValue(r.Context(), userKey, user)
	ctx = context.WithValue(ctx, tokenKey, token)
	ctx = context.WithValue(ctx, serverKey, s)
	return r.WithContext(ctx)
}

func serverFromRequest(r *http.Request) *Server {
	s, _ := r.Context().Value(serverKey).(*Server)
	return s
}

func (s *Server) deny(r *http.Request, message string) {
	if s != nil {
		s.logSecurityEvent(r, "authz.denied", r.Method+" "+r.URL.Path, message)
	}
}

// ClientIP returns the TCP peer address normalized for throttling; X-Forwarded-For is never trusted.
func ClientIP(r *http.Request) string {
	raw := r.RemoteAddr
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	raw = strings.TrimSpace(raw)
	raw = strings.TrimPrefix(raw, "::ffff:")
	if zone := strings.IndexByte(raw, '%'); zone >= 0 {
		raw = raw[:zone]
	}
	if raw == "::1" {
		return "127.0.0.1"
	}
	if raw == "" {
		return "unknown"
	}
	return raw
}

// RequestIP returns the audit IP: peer address, or the left-most X-Forwarded-For entry when trustProxy is on.
func RequestIP(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if first != "" {
				return first
			}
		}
	}
	return ClientIP(r)
}

func requestScheme(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]); proto != "" {
			return strings.ToLower(proto)
		}
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

func (s *Server) isSecure(r *http.Request) bool {
	return requestScheme(r, s.Config.TrustProxy) == "https"
}

// ── JSON helpers ───────────────────────────────────────────────────────────

// WriteJSON writes a JSON response with the given status code.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if v == nil {
		return
	}
	if raw, ok := v.(json.RawMessage); ok {
		_, _ = w.Write(raw)
		return
	}
	_ = json.NewEncoder(w).Encode(v)
}

// WriteError maps *model.AppError to the standard envelope; unexpected errors become 500 INTERNAL_ERROR.
func WriteError(w http.ResponseWriter, err error) {
	var appErr *model.AppError
	if errors.As(err, &appErr) {
		WriteJSON(w, appErr.Status, model.ErrorEnvelope{Error: model.ErrorBody{Code: appErr.Code, Message: appErr.Message, Details: appErr.Details}})
		return
	}
	log.Printf("[vantage] unexpected internal error (%T)", err)
	WriteJSON(w, http.StatusInternalServerError, model.ErrorEnvelope{Error: model.ErrorBody{Code: "INTERNAL_ERROR", Message: "服务器处理请求时发生错误。"}})
}

// DecodeJSON strictly decodes an optional JSON body (unknown fields rejected, 1 MiB limit).
// An empty body leaves dst untouched, matching Express's {} body for empty JSON requests.
func DecodeJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxJSONBody+1))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return model.NewAppError(413, "PAYLOAD_TOO_LARGE", "请求体超过大小限制。")
		}
		return model.NewAppError(400, "INVALID_REQUEST", "请求体或内容编码无效。")
	}
	if len(data) > maxJSONBody {
		return model.NewAppError(413, "PAYLOAD_TOO_LARGE", "请求体超过大小限制。")
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var syntaxErr *json.SyntaxError
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &syntaxErr) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
			return model.NewAppError(400, "INVALID_JSON", "请求体不是有效的 JSON。")
		}
		if errors.As(err, &typeErr) || strings.HasPrefix(err.Error(), "json: unknown field") {
			return model.NewAppError(400, "VALIDATION_ERROR", "请求参数无效。")
		}
		return model.NewAppError(400, "INVALID_JSON", "请求体不是有效的 JSON。")
	}
	if dec.More() {
		return model.NewAppError(400, "INVALID_JSON", "请求体不是有效的 JSON。")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return model.NewAppError(400, "INVALID_JSON", "请求体不是有效的 JSON。")
	}
	return nil
}

type apiFunc func(w http.ResponseWriter, r *http.Request) error

func (s *Server) handle(h apiFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := h(w, r); err != nil {
			s.writeError(w, r, err)
		}
	}
}

func (s *Server) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var appErr *model.AppError
	if errors.As(err, &appErr) {
		if appErr.Code == "FORBIDDEN" {
			s.logSecurityEvent(r, "authz.denied", r.Method+" "+r.URL.Path, appErr.Message)
		} else if appErr.Code == "CSRF_FAILED" {
			s.logSecurityEvent(r, "csrf.rejected", r.Method+" "+r.URL.Path, appErr.Message)
		}
	}
	WriteError(w, err)
}

// logSecurityEvent writes bounded failure audit rows (at most five per source per minute).
func (s *Server) logSecurityEvent(r *http.Request, action, target, detail string) {
	if err := s.securityLogGate.Consume(action + ":" + ClientIP(r)); err != nil {
		return
	}
	user := UserFromRequest(r)
	actorName := "匿名请求"
	var actorID *int64
	if user != nil {
		actorName = user.DisplayName
		id := user.ID
		actorID = &id
	}
	_ = s.Trail.Log(store.AuditEntry{
		ActorID:   actorID,
		ActorName: actorName,
		Action:    action,
		Target:    target,
		Result:    "failure",
		Detail:    detail,
		IP:        RequestIP(r, s.Config.TrustProxy),
	})
}

// ── middleware helpers for sibling modules ─────────────────────────────────

// RequireAuth rejects anonymous requests with 401. The outer middleware already enforces this
// for non-public /api routes; it is exported for handlers that want an explicit guard.
func RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if UserFromRequest(r) == nil {
			WriteError(w, model.NewAppError(401, "UNAUTHENTICATED", "请先登录控制台。"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequireRole allows only the listed roles (admins must be listed explicitly, matching requireRole).
// Scoped (non-admin) API keys never pass role-only gates implicitly: they may only access
// endpoints gated by RequirePermission (or read-only GETs) matching their explicit grants.
func RequireRole(roles ...model.Role) func(http.Handler) http.Handler {
	allowed := map[model.Role]bool{}
	for _, role := range roles {
		allowed[role] = true
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user := UserFromRequest(r)
			if user == nil {
				WriteError(w, model.NewAppError(401, "UNAUTHENTICATED", "请先登录控制台。"))
				return
			}
			if APIKeyFromRequest(r) != nil && user.Role != model.RoleAdmin {
				const message = "当前自定义权限 API 密钥无权访问该角色级接口。"
				serverFromRequest(r).deny(r, message)
				WriteError(w, model.NewAppError(403, "FORBIDDEN", message))
				return
			}
			if !allowed[user.Role] {
				const message = "当前账号没有执行此操作的权限。"
				serverFromRequest(r).deny(r, message)
				WriteError(w, model.NewAppError(403, "FORBIDDEN", message))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequirePermission allows the request when the user holds at least one listed permission (admins always pass).
func RequirePermission(permissions ...model.Permission) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user := UserFromRequest(r)
			if user == nil {
				WriteError(w, model.NewAppError(401, "UNAUTHENTICATED", "请先登录控制台。"))
				return
			}
			ok := false
			for _, p := range permissions {
				if model.HasPermission(user, p) {
					ok = true
					break
				}
			}
			if !ok {
				const message = "当前账号没有执行此操作的权限。"
				serverFromRequest(r).deny(r, message)
				WriteError(w, model.NewAppError(403, "FORBIDDEN", message))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func WrapRole(h http.HandlerFunc, roles ...model.Role) http.HandlerFunc {
	return RequireRole(roles...)(h).ServeHTTP
}

func WrapPermission(h http.HandlerFunc, permissions ...model.Permission) http.HandlerFunc {
	return RequirePermission(permissions...)(h).ServeHTTP
}

// ── outer pipeline ─────────────────────────────────────────────────────────

var publicExact = map[string]bool{
	"/api/health":                             true,
	"/api/meta":                               true,
	"/api/auth/me":                            true,
	"/api/auth/login":                         true,
	"/api/auth/login/totp":                    true,
	"/api/auth/login/recovery":                true,
	"/api/auth/logout":                        true,
	"/api/auth/webauthn/status":               true,
	"/api/auth/webauthn/authenticate/options": true,
	"/api/auth/webauthn/authenticate/verify":  true,
	"/api/ingest/flows":                       true,
}

func isAPIPath(path string) bool { return path == "/api" || strings.HasPrefix(path, "/api/") }

func isPublicAPIPath(method, path string) bool {
	if publicExact[path] {
		return true
	}
	if strings.HasPrefix(path, "/api/auth/oidc/") {
		return true
	}
	// The login page needs the appearance config and its uploaded images before
	// any session exists; writes to the same paths still require admin auth.
	if method == http.MethodGet || method == http.MethodHead {
		return path == "/api/appearance" || strings.HasPrefix(path, "/api/appearance/assets/")
	}
	return false
}

func isCSRFExempt(path string) bool {
	return path == "/api/ingest/flows" || strings.HasPrefix(path, "/api/auth/oidc/")
}

// allowsMultipartUpload permits only admin appearance image upload and admin
// offline upgrade bundle upload to use multipart/form-data; CSRF origin/header
// checks still run beforehand.
func allowsMultipartUpload(r *http.Request, mediaType string) bool {
	if r.Method != http.MethodPost || mediaType != "multipart/form-data" {
		return false
	}
	return r.URL.Path == "/api/appearance/assets" || r.URL.Path == "/api/system/upgrade/upload"
}

// allowsMFAEnrollmentExempt reports which self-service routes remain reachable while an account
// still owes MFA enrollment under the configured policy (mirrors app.ts ordering).
func allowsWhileEnrollmentRequired(path string) bool {
	if path == "/api/auth/me" || path == "/api/auth/logout" || path == "/api/auth/profile" || path == "/api/auth/activity" {
		return true
	}
	// Avatar images carry no protected data and must render inside the enrollment self-service pages.
	if strings.HasPrefix(path, "/api/users/") && strings.HasSuffix(path, "/avatar") {
		return true
	}
	for _, prefix := range []string{"/api/auth/mfa", "/api/auth/webauthn/credentials", "/api/auth/webauthn/register/", "/api/auth/webauthn/step-up/"} {
		if path == strings.TrimSuffix(prefix, "/") || strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

func (s *Server) setSecurityHeaders(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	h.Set("Content-Security-Policy", contentSecurityPolicy)
	if s.isSecure(r) {
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}
	if isAPIPath(r.URL.Path) {
		h.Set("Cache-Control", "no-store")
	}
}

func sanitizeLogField(value string) string {
	cleaned := strings.NewReplacer("\r", "", "\n", "").Replace(value)
	if len(cleaned) > 256 {
		cleaned = cleaned[:256] + "..."
	}
	return cleaned
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("[vantage] panic serving %q %q: %v\n%s", sanitizeLogField(r.Method), sanitizeLogField(r.URL.Path), p, debug.Stack())
			if !headerWritten(w) {
				WriteError(w, errors.New("panic"))
			}
		}
	}()
	s.setSecurityHeaders(w, r)

	// Machine API keys are resolved before cookies. A request that presents a key header on
	// a protected API path is authenticated by that key alone; cookies are ignored (no
	// fallback) and its CSRF header/content-type gates are skipped once the key verifies.
	if isAPIPath(r.URL.Path) && apiKeyEligiblePath(r) {
		if creds, present := apiKeyCredentialsFromRequest(r); present {
			s.handleAPIKeyRequest(w, r, creds)
			return
		}
	}

	// cookie-parser + session resolution run before CSRF/authorization.
	token := ""
	if cookie, err := r.Cookie(auth.SessionCookie); err == nil {
		token = cookie.Value
	}
	var user *model.SessionUser
	if token != "" {
		resolved, err := s.Auth.ResolveSession(token)
		if err != nil {
			log.Printf("[vantage] session resolve error: %v", err)
			s.writeError(w, r, err)
			return
		}
		user = resolved
		// A browser write (POST/PUT/DELETE) is deliberate user activity; background polls are GETs
		// and deliberately never extend the inactivity timer.
		if user != nil && isAPIPath(r.URL.Path) && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions && r.URL.Path != "/api/auth/logout" {
			s.Auth.TouchSession(token)
		}
	}
	r = s.withUser(r, user, token)

	if isAPIPath(r.URL.Path) {
		method := r.Method
		if method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions && !isCSRFExempt(r.URL.Path) {
			if origin := r.Header.Get("Origin"); origin != "" {
				expected := requestScheme(r, s.Config.TrustProxy) + "://" + r.Host
				if origin != expected {
					s.writeError(w, r, model.NewAppError(403, "CSRF_FAILED", "跨站请求已被拒绝。"))
					return
				}
			}
			if s.Config.CSRFRequireHeader && r.Header.Get("X-Vantage-Client") != "web" {
				s.writeError(w, r, model.NewAppError(403, "CSRF_FAILED", "缺少浏览器客户端校验请求头，写请求已被拒绝。"))
				return
			}
			mediaType := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
			if method != http.MethodDelete && mediaType != "application/json" && !allowsMultipartUpload(r, mediaType) {
				s.writeError(w, r, model.NewAppError(415, "UNSUPPORTED_MEDIA_TYPE", "写操作需要使用 application/json。"))
				return
			}
		}
		if !isPublicAPIPath(r.Method, r.URL.Path) {
			if user == nil {
				s.writeError(w, r, model.NewAppError(401, "UNAUTHENTICATED", "请先登录控制台。"))
				return
			}
			if user.MfaEnrollmentRequired && !allowsWhileEnrollmentRequired(r.URL.Path) {
				s.writeError(w, r, model.NewAppError(403, "MFA_ENROLLMENT_REQUIRED", "当前安全策略要求先绑定多因素认证。", map[string]any{"enrollmentRequired": true}))
				return
			}
		}
		// Probe with mux.Handler to return the JSON 404 envelope, then dispatch through ServeHTTP
		// so Go 1.22 path wildcards ({id}, {name}) are populated into r.PathValue.
		_, pattern := s.mux.Handler(r)
		if pattern == "" {
			s.writeError(w, r, model.NewAppError(404, "NOT_FOUND", "接口不存在。"))
			return
		}
		s.mux.ServeHTTP(w, r)
		return
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		s.serveStatic(w, r)
		return
	}
	s.writeError(w, r, model.NewAppError(404, "NOT_FOUND", "资源不存在。"))
}

// headerWritten is best-effort; WriteError on an already-started response is harmless in net/http.
func headerWritten(http.ResponseWriter) bool { return false }

// VerifyRequestAuthStillValid re-checks whether the cookie session or API key
// that authenticated r is still active (not revoked, expired, or disabled).
// Long-lived SSE streams call this periodically and before emitting events so
// revoking a session or API key terminates the stream promptly.
func (s *Server) VerifyRequestAuthStillValid(r *http.Request) bool {
	if s == nil || r == nil {
		return false
	}
	if APIKeyFromRequest(r) != nil {
		if s.APIKeys == nil {
			return false
		}
		creds, ok := apiKeyCredentialsFromRequest(r)
		if !ok || creds.malformed || creds.token == "" {
			return false
		}
		_, err := s.APIKeys.Authenticate(creds.token, time.Now().UnixMilli())
		return err == nil
	}
	token := sessionTokenFromRequest(r)
	if len(token) < 20 || s.Auth == nil {
		return false
	}
	user, err := s.Auth.ResolveSession(token)
	return err == nil && user != nil
}

// ParseUserIDParam mirrors app.ts userIdParam: only positive canonical integers up to 16 digits.
func parseUserIDParam(raw string) (int64, error) {
	if raw == "" || raw[0] < '1' || raw[0] > '9' || len(raw) > 16 {
		return 0, model.NewAppError(404, "USER_NOT_FOUND", "用户不存在。")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, model.NewAppError(404, "USER_NOT_FOUND", "用户不存在。")
		}
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, model.NewAppError(404, "USER_NOT_FOUND", "用户不存在。")
	}
	return id, nil
}

func positiveIntParam(raw, name string, fallback, max int64) (int64, error) {
	if raw == "" {
		return fallback, nil
	}
	if raw[0] < '1' || raw[0] > '9' {
		return 0, model.NewAppError(400, "VALIDATION_ERROR", "分页参数 "+name+" 必须是正整数。")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, model.NewAppError(400, "VALIDATION_ERROR", "分页参数 "+name+" 必须是正整数。")
		}
	}
	parsed, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || parsed < 1 {
		return 0, model.NewAppError(400, "VALIDATION_ERROR", "分页参数 "+name+" 超出有效范围。")
	}
	if parsed > max {
		return max, nil
	}
	return parsed, nil
}
