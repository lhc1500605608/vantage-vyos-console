package httpapi

import (
	"net/http"
	"net/url"
	"strings"

	"vantage/internal/model"
)

func (s *Server) initOIDC() error {
	opts, err := loadOIDCOptions()
	if err != nil {
		return err
	}
	s.oidc = newOIDCRuntime(s, opts)
	return nil
}

func (s *Server) registerOIDCRoutes() {
	s.mux.HandleFunc("GET /api/auth/oidc/status", s.handle(func(w http.ResponseWriter, r *http.Request) error {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		WriteJSON(w, http.StatusOK, map[string]any{"enabled": s.oidc.opts.Enabled, "label": s.oidc.opts.Label})
		return nil
	}))
	s.mux.HandleFunc("GET /api/auth/oidc/start", s.handle(s.oidc.handleStart))
	s.mux.HandleFunc("GET /api/auth/oidc/callback", s.handle(s.oidc.handleCallback))
}

func (o *oidcRuntime) handleStart(w http.ResponseWriter, r *http.Request) error {
	if !o.opts.Enabled {
		return model.NewAppError(404, "OIDC_DISABLED", "企业 SSO 未启用。")
	}
	location, state, err := o.beginAuthorization(r)
	if err != nil {
		reason := oidcSafeReason(err)
		o.auditFailure(r, reason)
		o.redirectFailure(w, r, reason)
		return nil
	}
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookie,
		Value:    state,
		Path:     oidcStateCookiePath,
		HttpOnly: true,
		Secure:   o.cookieSecure(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(oidcTransactionTTLMs / 1000),
		Expires:  nowTime().Add(oidcTransactionTTL()),
	})
	w.Header().Set("Location", location)
	w.WriteHeader(http.StatusFound)
	return nil
}

func (o *oidcRuntime) handleCallback(w http.ResponseWriter, r *http.Request) error {
	if !o.opts.Enabled {
		return model.NewAppError(404, "OIDC_DISABLED", "企业 SSO 未启用。")
	}
	o.clearStateCookie(w, r)
	user, err := o.completeAuthorization(r)
	if err != nil {
		reason := oidcSafeReason(err)
		o.auditFailure(r, reason)
		o.redirectFailure(w, r, reason)
		return nil
	}
	ip := RequestIP(r, o.server.Config.TrustProxy)
	token, expiresAt, err := o.server.Auth.CreateSession(user, ip, r.UserAgent())
	if err != nil {
		o.auditFailure(r, "provider_unavailable")
		o.redirectFailure(w, r, "provider_unavailable")
		return nil
	}
	o.server.setSessionCookie(w, token, expiresAt)
	o.auditSuccess(r, user)
	w.Header().Set("Location", o.opts.PostLoginPath)
	w.WriteHeader(http.StatusFound)
	return nil
}

func (o *oidcRuntime) cookieSecure(r *http.Request) bool {
	if o.server.isSecure(r) {
		return true
	}
	u, err := url.Parse(o.opts.RedirectURI)
	return err == nil && strings.EqualFold(u.Scheme, "https")
}

func (o *oidcRuntime) clearStateCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookie,
		Value:    "",
		Path:     oidcStateCookiePath,
		HttpOnly: true,
		Secure:   o.cookieSecure(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Expires:  timeUnix(1, 0),
	})
}

func (o *oidcRuntime) redirectFailure(w http.ResponseWriter, r *http.Request, reason string) {
	w.Header().Set("Location", "/login?sso_error=oidc_failed&reason="+url.QueryEscape(reason))
	w.WriteHeader(http.StatusFound)
}

func (o *oidcRuntime) auditSuccess(r *http.Request, user *model.SessionUser) {
	issuerHost := "unknown"
	if u, err := url.Parse(o.opts.Issuer); err == nil && u.Host != "" {
		issuerHost = u.Host
	}
	uid := user.ID
	_ = o.server.Trail.Log(oidcAuditEntry(&uid, user.DisplayName, "auth.oidc.login.success", user.Username, "success", "issuer="+issuerHost, RequestIP(r, o.server.Config.TrustProxy)))
}

func (o *oidcRuntime) auditFailure(r *http.Request, reason string) {
	now := nowMillis()
	key := RequestIP(r, o.server.Config.TrustProxy)
	if key == "" {
		key = "unknown"
	}
	if !o.failureGate.consume(key, now) {
		return
	}
	_ = o.server.Trail.Log(oidcAuditEntry(nil, "OIDC SSO", "auth.oidc.login.failure", "oidc", "failure", "reason="+reason, key))
}
