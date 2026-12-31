package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"vantage/internal/auth"
	"vantage/internal/model"
)

func wantsExtendedMfaJSON(r *http.Request) bool {
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json")
}

func appErrorCode(err error) string {
	var appErr *model.AppError
	if errors.As(err, &appErr) {
		return appErr.Code
	}
	return ""
}

func errorMessage(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (s *Server) setSessionCookie(w http.ResponseWriter, token string, expiresAt int64) {
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookie,
		Value:    token,
		Path:     "/api",
		HttpOnly: true,
		Secure:   s.Config.CookieSecure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   s.Config.SessionTTLHours * 3600,
		Expires:  time.UnixMilli(expiresAt),
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookie,
		Value:    "",
		Path:     "/api",
		HttpOnly: true,
		Secure:   s.Config.CookieSecure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
		Expires:  time.Unix(1, 0),
	})
}

func runeLen(s string) int { return utf8.RuneCountInString(s) }

// authInfo builds the session response, advertising the inactivity policy only to signed-in users.
func (s *Server) authInfo(user *model.SessionUser) model.AuthInfo {
	info := model.AuthInfo{User: user, Mode: s.Config.Mode}
	if user != nil {
		info.Session = &model.SessionPolicy{IdleMinutes: s.Auth.IdleMinutes(), TTLHours: s.Auth.TTLHours()}
	}
	return info
}

type loginInput struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type loginTotpInput struct {
	ChallengeToken string `json:"challengeToken"`
	Code           string `json:"code"`
}

type recoveryLoginInput struct {
	ChallengeToken string `json:"challengeToken"`
	RecoveryCode   string `json:"recoveryCode"`
}

type mfaCodeInput struct {
	Code string `json:"code"`
}

type mfaDisableInput struct {
	Password string `json:"password"`
	Code     string `json:"code"`
}

type passwordConfirmInput struct {
	Password string `json:"password"`
}

type webauthnRegisterOptionsInput struct {
	Name *string `json:"name"`
}

type webauthnRegisterVerifyInput struct {
	Response json.RawMessage `json:"response"`
	Name     *string         `json:"name"`
}

type webauthnRenameInput struct {
	Name string `json:"name"`
}

type webauthnAuthOptionsInput struct {
	ChallengeToken *string `json:"challengeToken"`
}

type webauthnAuthVerifyInput struct {
	ChallengeID string          `json:"challengeId"`
	Response    json.RawMessage `json:"response"`
}

func isNullJSON(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	return trimmed == "" || trimmed == "null" || trimmed == "undefined"
}

func (s *Server) registerAuthRoutes() {
	s.mux.HandleFunc("GET /api/health", s.handle(func(w http.ResponseWriter, r *http.Request) error {
		WriteJSON(w, http.StatusOK, map[string]any{"status": "ok", "mode": s.Config.Mode})
		return nil
	}))

	s.mux.HandleFunc("GET /api/meta", s.handle(func(w http.ResponseWriter, r *http.Request) error {
		meta := model.Meta{
			Mode: s.Config.Mode, Product: s.Config.Product, Version: s.Config.Version,
			Features: model.MetaFeatures{Containers: s.Config.Containers.Enabled, Registry: s.Config.Containers.Enabled},
		}
		if s.Config.Mode == model.ModeDemo {
			accounts := []model.DemoAccount{}
			for _, account := range s.Config.DemoAccounts {
				if builtin, ok := configBuiltinDemoPasswords[account.Username]; ok && account.Password == builtin {
					accounts = append(accounts, account)
				}
			}
			meta.DemoAccounts = &accounts
		}
		WriteJSON(w, http.StatusOK, meta)
		return nil
	}))

	s.mux.HandleFunc("GET /api/auth/webauthn/status", s.handle(func(w http.ResponseWriter, r *http.Request) error {
		WriteJSON(w, http.StatusOK, model.WebAuthnStatus{Enabled: s.WebAuthn.Available()})
		return nil
	}))

	s.mux.HandleFunc("GET /api/auth/me", s.handle(func(w http.ResponseWriter, r *http.Request) error {
		WriteJSON(w, http.StatusOK, s.authInfo(UserFromRequest(r)))
		return nil
	}))
	s.mux.HandleFunc("PUT /api/auth/profile", s.handle(s.updateOwnProfile))
	s.mux.HandleFunc("GET /api/users/{id}/avatar", s.handle(s.userAvatar))

	s.mux.HandleFunc("POST /api/auth/login", s.handle(s.login))
	s.mux.HandleFunc("POST /api/auth/login/totp", s.handle(s.loginTOTP))
	s.mux.HandleFunc("POST /api/auth/login/recovery", s.handle(s.loginRecovery))
	s.mux.HandleFunc("POST /api/auth/webauthn/authenticate/options", s.handle(s.webauthnAuthenticateOptions))
	s.mux.HandleFunc("POST /api/auth/webauthn/authenticate/verify", s.handle(s.webauthnAuthenticateVerify))
	s.mux.HandleFunc("POST /api/auth/logout", s.handle(s.logout))

	s.mux.HandleFunc("GET /api/auth/mfa", s.handle(s.mfaStatus))
	s.mux.HandleFunc("POST /api/auth/mfa/setup", s.handle(s.mfaSetup))
	s.mux.HandleFunc("POST /api/auth/mfa/enable", s.handle(s.mfaEnable))
	s.mux.HandleFunc("POST /api/auth/mfa/recovery-codes/regenerate", s.handle(s.mfaRegenerateRecoveryCodes))
	s.mux.HandleFunc("POST /api/auth/mfa/disable", s.handle(s.mfaDisable))

	s.mux.HandleFunc("GET /api/auth/webauthn/credentials", s.handle(s.webauthnCredentials))
	s.mux.HandleFunc("POST /api/auth/webauthn/register/options", s.handle(s.webauthnRegisterOptions))
	s.mux.HandleFunc("POST /api/auth/webauthn/register/verify", s.handle(s.webauthnRegisterVerify))
	s.mux.HandleFunc("POST /api/auth/webauthn/step-up/options", s.handle(s.webauthnStepUpOptions))
	s.mux.HandleFunc("POST /api/auth/webauthn/step-up/verify", s.handle(s.webauthnStepUpVerify))
	s.mux.HandleFunc("POST /api/auth/webauthn/credentials/{id}/rename", s.handle(s.webauthnRename))
	s.mux.HandleFunc("POST /api/auth/webauthn/credentials/{id}/delete", s.handle(s.webauthnDelete))
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) error {
	var input loginInput
	if err := DecodeJSON(r, &input); err != nil {
		return err
	}
	username := strings.TrimSpace(input.Username)
	if username == "" || runeLen(username) > 64 || runeLen(input.Password) < 1 || runeLen(input.Password) > 256 {
		return model.NewAppError(400, "VALIDATION_ERROR", "请输入用户名和密码。")
	}
	password := input.Password
	ipKey := ClientIP(r)
	accountKey := strings.ToLower(username)
	sourceAccountKey := ipKey + "|" + accountKey
	if err := s.loginGate.Consume(ipKey); err != nil {
		s.logSecurityEvent(r, "auth.login.throttled", "login:"+username, errorMessage(err))
		return err
	}
	for _, check := range []struct {
		throttle *auth.LoginThrottle
		key      string
	}{
		{s.sourceAccountThrottle, sourceAccountKey},
		{s.ipFailureThrottle, ipKey},
		{s.accountThrottle, accountKey},
	} {
		if err := check.throttle.Check(check.key); err != nil {
			s.logSecurityEvent(r, "auth.login.throttled", "login:"+username, errorMessage(err))
			return err
		}
	}
	user, err := s.Auth.VerifyCredentials(username, password)
	if err != nil {
		return err
	}
	ip := RequestIP(r, s.Config.TrustProxy)
	if user == nil {
		s.sourceAccountThrottle.Fail(sourceAccountKey)
		s.ipFailureThrottle.Fail(ipKey)
		s.accountThrottle.Fail(accountKey)
		_ = s.Trail.Log(storeAuditLoginFailure(username, "凭据不正确", ip))
		return model.NewAppError(401, "INVALID_CREDENTIALS", "用户名或密码不正确。")
	}
	s.sourceAccountThrottle.Succeed(sourceAccountKey)
	s.accountThrottle.Succeed(accountKey)
	now := time.Now().UnixMilli()
	if user.MfaEnabled {
		token, expiresAt, err := s.MFA.CreateChallenge(user.ID, ip, now)
		if err != nil {
			return err
		}
		uid := user.ID
		_ = s.Trail.Log(storeAuditEntry(&uid, user.DisplayName, "auth.login.mfa.challenge", user.Username, "success", "密码校验通过，等待动态码验证", ip))
		status, err := s.MFA.Status(user.ID)
		if err != nil {
			return err
		}
		WriteJSON(w, http.StatusOK, model.LoginChallenge{MfaRequired: true, ChallengeToken: token, ExpiresAt: expiresAt, Mode: s.Config.Mode, Methods: status.MfaMethods})
		return nil
	}
	token, expiresAt, err := s.Auth.CreateSession(user, ip, r.UserAgent())
	if err != nil {
		return err
	}
	uid := user.ID
	_ = s.Trail.Log(storeAuditEntry(&uid, user.DisplayName, "auth.login.success", user.Username, "success", "", ip))
	s.setSessionCookie(w, token, expiresAt)
	WriteJSON(w, http.StatusOK, s.authInfo(user))
	return nil
}

func (s *Server) loginTOTP(w http.ResponseWriter, r *http.Request) error {
	if err := s.loginGate.Consume(ClientIP(r)); err != nil {
		s.logSecurityEvent(r, "auth.login.throttled", "login:mfa", errorMessage(err))
		return err
	}
	var input loginTotpInput
	if err := DecodeJSON(r, &input); err != nil {
		return err
	}
	if len(input.ChallengeToken) < 20 || len(input.ChallengeToken) > 256 || len(input.Code) < 1 || runeLen(input.Code) > 32 {
		return model.NewAppError(400, "VALIDATION_ERROR", "请提供有效的 MFA 挑战令牌与 6 位动态码。")
	}
	now := time.Now().UnixMilli()
	user, err := s.MFA.VerifyChallenge(input.ChallengeToken, input.Code, now)
	if err != nil {
		code := appErrorCode(err)
		if code == "MFA_INVALID_CODE" || code == "MFA_CHALLENGE_INVALID" || code == "MFA_UNAVAILABLE" {
			detail := "验证请求无效或已过期"
			if code == "MFA_INVALID_CODE" {
				detail = "动态码校验失败"
			} else if code == "MFA_UNAVAILABLE" {
				detail = "MFA 数据密钥不可用"
			}
			s.logSecurityEvent(r, "auth.login.mfa.failure", "login:mfa", detail)
		}
		return err
	}
	ip := RequestIP(r, s.Config.TrustProxy)
	token, expiresAt, err := s.Auth.CreateSession(user, ip, r.UserAgent())
	if err != nil {
		return err
	}
	uid := user.ID
	_ = s.Trail.Log(storeAuditEntry(&uid, user.DisplayName, "auth.login.mfa.success", user.Username, "success", "密码与动态码验证通过", ip))
	s.setSessionCookie(w, token, expiresAt)
	WriteJSON(w, http.StatusOK, s.authInfo(user))
	return nil
}

func (s *Server) loginRecovery(w http.ResponseWriter, r *http.Request) error {
	if err := s.loginGate.Consume(ClientIP(r)); err != nil {
		s.logSecurityEvent(r, "auth.login.throttled", "login:mfa:recovery", errorMessage(err))
		return err
	}
	var input recoveryLoginInput
	if err := DecodeJSON(r, &input); err != nil {
		return err
	}
	if len(input.ChallengeToken) < 20 || len(input.ChallengeToken) > 256 || len(input.RecoveryCode) < 1 || runeLen(input.RecoveryCode) > 128 {
		return model.NewAppError(400, "VALIDATION_ERROR", "请提供有效的 MFA 挑战令牌与恢复码。")
	}
	now := time.Now().UnixMilli()
	user, err := s.MFA.VerifyRecoveryChallenge(input.ChallengeToken, input.RecoveryCode, now)
	if err != nil {
		code := appErrorCode(err)
		if code == "MFA_INVALID_CODE" || code == "MFA_CHALLENGE_INVALID" {
			detail := "验证请求无效或已过期"
			if code == "MFA_INVALID_CODE" {
				detail = "恢复码校验失败"
			}
			s.logSecurityEvent(r, "auth.login.mfa.failure", "login:mfa:recovery", detail)
		}
		return err
	}
	ip := RequestIP(r, s.Config.TrustProxy)
	token, expiresAt, err := s.Auth.CreateSession(user, ip, r.UserAgent())
	if err != nil {
		return err
	}
	uid := user.ID
	_ = s.Trail.Log(storeAuditEntry(&uid, user.DisplayName, "auth.login.mfa.recovery.success", user.Username, "success", "密码与一次性恢复码验证通过；该恢复码已失效", ip))
	s.setSessionCookie(w, token, expiresAt)
	WriteJSON(w, http.StatusOK, s.authInfo(user))
	return nil
}

func (s *Server) webauthnAuthenticateOptions(w http.ResponseWriter, r *http.Request) error {
	if err := s.loginGate.Consume(ClientIP(r)); err != nil {
		s.logSecurityEvent(r, "auth.login.throttled", "login:webauthn", errorMessage(err))
		return err
	}
	var input webauthnAuthOptionsInput
	if err := DecodeJSON(r, &input); err != nil {
		return err
	}
	if input.ChallengeToken != nil && (len(*input.ChallengeToken) < 1 || len(*input.ChallengeToken) > 256) {
		return model.NewAppError(400, "VALIDATION_ERROR", "通行密钥登录参数无效。")
	}
	result, err := s.WebAuthn.BeginAuthentication(input.ChallengeToken, time.Now().UnixMilli())
	if err != nil {
		return err
	}
	WriteJSON(w, http.StatusOK, result)
	return nil
}

func (s *Server) webauthnAuthenticateVerify(w http.ResponseWriter, r *http.Request) error {
	if err := s.loginGate.Consume(ClientIP(r)); err != nil {
		s.logSecurityEvent(r, "auth.login.throttled", "login:webauthn", errorMessage(err))
		return err
	}
	var input webauthnAuthVerifyInput
	if err := DecodeJSON(r, &input); err != nil {
		return err
	}
	if len(input.ChallengeID) < 1 || len(input.ChallengeID) > 256 || isNullJSON(input.Response) {
		return model.NewAppError(400, "VALIDATION_ERROR", "请提供有效的通行密钥验证响应。")
	}
	user, err := s.WebAuthn.FinishAuthentication(input.ChallengeID, input.Response, time.Now().UnixMilli())
	if err != nil {
		code := appErrorCode(err)
		if code == "WEBAUTHN_LOGIN_FAILED" || code == "MFA_CHALLENGE_INVALID" || code == "WEBAUTHN_UNAVAILABLE" {
			detail := "通行密钥验证失败"
			if code == "WEBAUTHN_UNAVAILABLE" {
				detail = "通行密钥服务不可用"
			}
			s.logSecurityEvent(r, "auth.login.webauthn.failure", "login:webauthn", detail)
		}
		return err
	}
	ip := RequestIP(r, s.Config.TrustProxy)
	token, expiresAt, err := s.Auth.CreateSession(user, ip, r.UserAgent())
	if err != nil {
		return err
	}
	uid := user.ID
	_ = s.Trail.Log(storeAuditEntry(&uid, user.DisplayName, "auth.login.webauthn.success", user.Username, "success", "通行密钥验证通过", ip))
	s.setSessionCookie(w, token, expiresAt)
	WriteJSON(w, http.StatusOK, s.authInfo(user))
	return nil
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) error {
	user := UserFromRequest(r)
	if user != nil {
		uid := user.ID
		_ = s.Trail.Log(storeAuditEntry(&uid, user.DisplayName, "auth.logout", user.Username, "success", "", RequestIP(r, s.Config.TrustProxy)))
	}
	if token := sessionTokenFromRequest(r); token != "" {
		if err := s.Auth.DestroySession(token); err != nil {
			return err
		}
	}
	s.clearSessionCookie(w)
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	return nil
}

func (s *Server) mfaStatus(w http.ResponseWriter, r *http.Request) error {
	user := UserFromRequest(r)
	status, err := s.MFA.Status(user.ID)
	if err != nil {
		return err
	}
	if wantsExtendedMfaJSON(r) {
		WriteJSON(w, http.StatusOK, status)
	} else {
		WriteJSON(w, http.StatusOK, model.MfaStatusLegacy{Available: status.Available, Enabled: status.Enabled})
	}
	return nil
}

func (s *Server) mfaSetup(w http.ResponseWriter, r *http.Request) error {
	user := UserFromRequest(r)
	result, err := s.MFA.Setup(user.ID, user.Username)
	if err != nil {
		return err
	}
	WriteJSON(w, http.StatusOK, result)
	return nil
}

func (s *Server) mfaEnable(w http.ResponseWriter, r *http.Request) error {
	var input mfaCodeInput
	if err := DecodeJSON(r, &input); err != nil {
		return err
	}
	if len(input.Code) < 1 || runeLen(input.Code) > 32 {
		return model.NewAppError(400, "VALIDATION_ERROR", "请输入身份验证器中的 6 位动态码。")
	}
	user := UserFromRequest(r)
	result, err := s.MFA.Enable(user.ID, input.Code)
	if err != nil {
		return err
	}
	detail := "已启用 TOTP 多因素认证"
	if len(result.RecoveryCodes) > 0 {
		detail = "已启用 TOTP 多因素认证并生成 " + itoa(len(result.RecoveryCodes)) + " 个一次性恢复码"
	}
	s.Audit(r, "auth.mfa.enabled", user.Username, detail)
	if wantsExtendedMfaJSON(r) {
		WriteJSON(w, http.StatusOK, result)
	} else {
		WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": true})
	}
	return nil
}

func (s *Server) mfaRegenerateRecoveryCodes(w http.ResponseWriter, r *http.Request) error {
	var input passwordConfirmInput
	if err := DecodeJSON(r, &input); err != nil {
		return err
	}
	if len(input.Password) < 1 || runeLen(input.Password) > 256 {
		return model.NewAppError(400, "VALIDATION_ERROR", "请输入当前密码以重新生成恢复码。")
	}
	user := UserFromRequest(r)
	result, err := s.MFA.RegenerateRecoveryCodes(user.ID, input.Password)
	if err != nil {
		return err
	}
	s.Audit(r, "auth.mfa.recovery_codes.regenerated", user.Username, "已重新生成 "+itoa(int(result.Remaining))+" 个一次性恢复码，旧恢复码全部失效")
	WriteJSON(w, http.StatusOK, result)
	return nil
}

func (s *Server) mfaDisable(w http.ResponseWriter, r *http.Request) error {
	var input mfaDisableInput
	if err := DecodeJSON(r, &input); err != nil {
		return err
	}
	if len(input.Password) < 1 || runeLen(input.Password) > 256 || len(input.Code) < 1 || runeLen(input.Code) > 32 {
		return model.NewAppError(400, "VALIDATION_ERROR", "请提供当前密码与动态验证码。")
	}
	user := UserFromRequest(r)
	result, err := s.MFA.Disable(user.ID, input.Password, input.Code)
	if err != nil {
		return err
	}
	if !result.Enabled {
		s.WebAuthn.ClearUserChallenges(user.ID)
	}
	detail := "已停用 TOTP 多因素认证并清除恢复码；当前会话保留"
	if result.Enabled {
		detail = "已停用 TOTP 多因素认证；仍保留通行密钥，当前会话保留"
	}
	s.Audit(r, "auth.mfa.disabled", user.Username, detail)
	WriteJSON(w, http.StatusOK, result)
	return nil
}

func (s *Server) webauthnCredentials(w http.ResponseWriter, r *http.Request) error {
	user := UserFromRequest(r)
	credentials, err := s.WebAuthn.List(user.ID)
	if err != nil {
		return err
	}
	WriteJSON(w, http.StatusOK, model.WebAuthnCredentialList{Available: s.WebAuthn.Available(), Credentials: credentials})
	return nil
}

func (s *Server) webauthnRegisterOptions(w http.ResponseWriter, r *http.Request) error {
	var input webauthnRegisterOptionsInput
	if err := DecodeJSON(r, &input); err != nil {
		return err
	}
	if input.Name != nil && runeLen(*input.Name) > 500 {
		return model.NewAppError(400, "VALIDATION_ERROR", "通行密钥名称参数无效。")
	}
	user := UserFromRequest(r)
	options, err := s.WebAuthn.BeginRegistration(user.ID, input.Name)
	if err != nil {
		return err
	}
	WriteJSON(w, http.StatusOK, options)
	return nil
}

func (s *Server) webauthnRegisterVerify(w http.ResponseWriter, r *http.Request) error {
	var input webauthnRegisterVerifyInput
	if err := DecodeJSON(r, &input); err != nil {
		return err
	}
	if isNullJSON(input.Response) || (input.Name != nil && runeLen(*input.Name) > 500) {
		return model.NewAppError(400, "VALIDATION_ERROR", "请提供有效的通行密钥注册响应。")
	}
	user := UserFromRequest(r)
	result, err := s.WebAuthn.FinishRegistration(user.ID, input.Response, input.Name, time.Now().UnixMilli())
	if err != nil {
		return err
	}
	credID := result.Credential.ID
	shortID := credID
	if len(shortID) > 12 {
		shortID = shortID[:12]
	}
	detail := "已绑定通行密钥「" + result.Credential.Name + "」 (" + shortID + "…)"
	if len(result.RecoveryCodes) > 0 {
		detail += "，并生成一次性恢复码"
	}
	s.Audit(r, "auth.webauthn.registered", user.Username, truncateRunes(detail, 300))
	WriteJSON(w, http.StatusOK, result)
	return nil
}

func (s *Server) webauthnStepUpOptions(w http.ResponseWriter, r *http.Request) error {
	var input struct{}
	if err := DecodeJSON(r, &input); err != nil {
		return err
	}
	user := UserFromRequest(r)
	result, err := s.WebAuthn.BeginStepUp(user.ID, time.Now().UnixMilli())
	if err != nil {
		return err
	}
	WriteJSON(w, http.StatusOK, result)
	return nil
}

func (s *Server) webauthnStepUpVerify(w http.ResponseWriter, r *http.Request) error {
	var input webauthnAuthVerifyInput
	if err := DecodeJSON(r, &input); err != nil {
		return err
	}
	if len(input.ChallengeID) < 1 || len(input.ChallengeID) > 256 || isNullJSON(input.Response) {
		return model.NewAppError(400, "VALIDATION_ERROR", "请提供有效的通行密钥验证响应。")
	}
	user := UserFromRequest(r)
	result, err := s.WebAuthn.FinishStepUp(user.ID, input.ChallengeID, input.Response, time.Now().UnixMilli())
	if err != nil {
		code := appErrorCode(err)
		if code == "WEBAUTHN_STEP_UP_FAILED" || code == "MFA_NOT_ENABLED" {
			detail := "通行密钥高风险验证失败"
			if code == "MFA_NOT_ENABLED" {
				detail = "账号未绑定通行密钥"
			}
			s.logSecurityEvent(r, "auth.webauthn.step_up.failure", "webauthn:step-up", detail)
		}
		return err
	}
	s.Audit(r, "auth.webauthn.step_up.success", user.Username, "已通过通行密钥完成高风险操作验证；仅限应用路由器变更，2 分钟内单次有效")
	WriteJSON(w, http.StatusOK, result)
	return nil
}

func (s *Server) webauthnRename(w http.ResponseWriter, r *http.Request) error {
	var input webauthnRenameInput
	if err := DecodeJSON(r, &input); err != nil {
		return err
	}
	if runeLen(input.Name) > 500 {
		return model.NewAppError(400, "VALIDATION_ERROR", "请输入 1–40 个字符的通行密钥名称。")
	}
	id := r.PathValue("id")
	user := UserFromRequest(r)
	metadata, err := s.WebAuthn.RenameCredential(user.ID, id, input.Name)
	if err != nil {
		return err
	}
	shortID := id
	if len(shortID) > 12 {
		shortID = shortID[:12]
	}
	s.Audit(r, "auth.webauthn.renamed", user.Username, truncateRunes("已重命名通行密钥 "+shortID+"… 为「"+metadata.Name+"」", 300))
	WriteJSON(w, http.StatusOK, metadata)
	return nil
}

func (s *Server) webauthnDelete(w http.ResponseWriter, r *http.Request) error {
	var input passwordConfirmInput
	if err := DecodeJSON(r, &input); err != nil {
		return err
	}
	if len(input.Password) < 1 || runeLen(input.Password) > 256 {
		return model.NewAppError(400, "VALIDATION_ERROR", "请输入当前密码以移除通行密钥。")
	}
	id := r.PathValue("id")
	user := UserFromRequest(r)
	result, err := s.WebAuthn.RemoveCredential(user.ID, id, input.Password)
	if err != nil {
		return err
	}
	shortID := id
	if len(shortID) > 12 {
		shortID = shortID[:12]
	}
	tail := "已停用多因素认证并清除恢复码"
	if result.MfaEnabled {
		tail = "仍保留其他多因素认证方式"
	}
	s.Audit(r, "auth.webauthn.removed", user.Username, "已移除通行密钥 "+shortID+"…；"+tail)
	WriteJSON(w, http.StatusOK, result)
	return nil
}
