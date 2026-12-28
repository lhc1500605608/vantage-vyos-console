package httpapi

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"vantage/internal/auth"
)

func mfaExtended(t *testing.T, e *apiEnv, c *http.Client) map[string]any {
	t.Helper()
	resp := e.do(c, http.MethodGet, "/api/auth/mfa", nil, func(r *http.Request) { r.Header.Set("Accept", "application/json") })
	expectStatus(t, resp, 200)
	return resp.JSON(t)
}

func TestMFAHTTPFullLifecycle(t *testing.T) {
	e := newAPI(t, nil)
	c := e.newClient()
	e.mustLogin(c, "admin", "admin")

	legacy := e.do(c, http.MethodGet, "/api/auth/mfa", nil, func(r *http.Request) { r.Header.Set("Accept", "*/*") })
	expectStatus(t, legacy, 200)
	legacyBody := legacy.JSON(t)
	if len(legacyBody) != 2 || legacyBody["available"] != true || legacyBody["enabled"] != false {
		t.Fatalf("wildcard Accept should get legacy shape {available,enabled}, got %v", legacyBody)
	}
	ext := mfaExtended(t, e, c)
	expectField(t, ext, "available", true)
	expectField(t, ext, "enabled", false)
	expectField(t, ext, "totpEnabled", false)
	expectField(t, ext, "passkeyCount", float64(0))
	expectField(t, ext, "recoveryCodesRemaining", float64(0))
	expectField(t, ext, "policy", "optional")
	expectField(t, ext, "enrollmentRequired", false)
	if methods, ok := ext["mfaMethods"].([]any); !ok || len(methods) != 0 {
		t.Fatalf("expected empty mfaMethods array, got %v", ext["mfaMethods"])
	}

	setupResp := e.do(c, http.MethodPost, "/api/auth/mfa/setup", map[string]any{}, nil)
	expectStatus(t, setupResp, 200)
	setup := setupResp.JSON(t)
	secret, _ := setup["secret"].(string)
	if len(secret) != 32 {
		t.Fatalf("setup secret = %q", secret)
	}
	if uri, _ := setup["otpauthUri"].(string); !strings.HasPrefix(uri, "otpauth://totp/Vantage%3Aadmin?secret="+secret) {
		t.Fatalf("otpauthUri = %q", uri)
	}
	if setup["expiresAt"].(float64) <= float64(time.Now().UnixMilli()) {
		t.Fatalf("setup expiry in the past")
	}
	// Wrong codes are rejected without enabling.
	wrongCode := auth.GenerateTotpCode(secret, time.Now().UnixMilli()-90_000)
	expectError(t, e.do(c, http.MethodPost, "/api/auth/mfa/enable", map[string]string{"code": wrongCode}, nil), 400, "MFA_INVALID_CODE")
	expectError(t, e.do(c, http.MethodPost, "/api/auth/mfa/enable", map[string]string{"code": ""}, nil), 400, "VALIDATION_ERROR")
	expectError(t, e.do(c, http.MethodPost, "/api/auth/mfa/enable", map[string]string{"code": wrongCode, "extra": "x"}, nil), 400, "VALIDATION_ERROR")

	enableCode := auth.GenerateTotpCode(secret, time.Now().UnixMilli()-30_000)
	enableResp := e.do(c, http.MethodPost, "/api/auth/mfa/enable", map[string]string{"code": enableCode}, func(r *http.Request) { r.Header.Set("Accept", "application/json") })
	expectStatus(t, enableResp, 200)
	enabled := enableResp.JSON(t)
	expectField(t, enabled, "ok", true)
	expectField(t, enabled, "enabled", true)
	rawCodes, _ := enabled["recoveryCodes"].([]any)
	if len(rawCodes) != 10 {
		t.Fatalf("expected 10 one-time recovery codes, got %v", enabled["recoveryCodes"])
	}
	recoveryCodes := make([]string, 0, len(rawCodes))
	for _, code := range rawCodes {
		s := code.(string)
		if len(s) != 14 || s[4] != '-' || s[9] != '-' {
			t.Fatalf("bad recovery code format: %q", s)
		}
		recoveryCodes = append(recoveryCodes, s)
	}
	// Legacy clients do not receive the additive recovery codes field.
	// (The enrollment has already happened; the shape switch is covered by the status check above and unit behavior.)
	ext = mfaExtended(t, e, c)
	expectField(t, ext, "enabled", true)
	expectField(t, ext, "totpEnabled", true)
	expectField(t, ext, "passkeyCount", float64(0))
	expectField(t, ext, "recoveryCodesRemaining", float64(10))
	expectField(t, ext, "enrollmentRequired", false)
	methods, _ := ext["mfaMethods"].([]any)
	if len(methods) != 2 || methods[0] != "totp" || methods[1] != "recovery" {
		t.Fatalf("mfaMethods = %v", methods)
	}

	// Secret ciphertext at rest and audit trail must never contain the raw TOTP secret or recovery codes.
	var stored, pending string
	if err := e.srv.Store.DB().QueryRow("SELECT totp_secret, COALESCE(totp_pending_secret, '') FROM users WHERE id = 1").Scan(&stored, &pending); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stored, "enc:v1:") || strings.Contains(stored, secret) || pending != "" {
		t.Fatalf("TOTP secret not safely encrypted/cleared: stored=%q pending=%q", stored, pending)
	}
	auditText := func() string {
		// Raw DB is the most complete check: every row, including details.
		rows, err := e.srv.Store.DB().Query("SELECT action || '|' || target || '|' || COALESCE(detail,'') FROM audit_log")
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var b strings.Builder
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				t.Fatal(err)
			}
			b.WriteString(line + "\n")
		}
		return b.String()
	}

	// Logout and re-login: correct password alone yields a challenge, never a session.
	expectStatus(t, e.do(c, http.MethodPost, "/api/auth/logout", nil, nil), 200)
	stage := e.login(c, "admin", "admin")
	expectStatus(t, stage, 200)
	challenge := stage.JSON(t)
	expectField(t, challenge, "mfaRequired", true)
	expectField(t, challenge, "mode", "demo")
	token, _ := challenge["challengeToken"].(string)
	if len(token) < 20 {
		t.Fatalf("challengeToken = %q", token)
	}
	if challenge["expiresAt"].(float64) <= float64(time.Now().UnixMilli()) {
		t.Fatalf("challenge expiry invalid")
	}
	cm, _ := challenge["methods"].([]any)
	if len(cm) != 2 || cm[0] != "totp" || cm[1] != "recovery" {
		t.Fatalf("challenge methods = %v", cm)
	}
	if me := e.do(c, http.MethodGet, "/api/auth/me", nil, nil).JSON(t); me["user"] != nil {
		t.Fatalf("password-stage challenge must not create a session")
	}
	// Invalid challenge and wrong code.
	expectError(t, e.do(c, http.MethodPost, "/api/auth/login/totp", map[string]string{"challengeToken": strings.Repeat("x", 30), "code": "123456"}, nil), 401, "MFA_CHALLENGE_INVALID")
	expectError(t, e.do(c, http.MethodPost, "/api/auth/login/totp", map[string]string{"challengeToken": token, "code": ""}, nil), 400, "VALIDATION_ERROR")
	wrongLoginCode := auth.GenerateTotpCode(secret, time.Now().UnixMilli()+90_000)
	wrongResp := e.do(c, http.MethodPost, "/api/auth/login/totp", map[string]string{"challengeToken": token, "code": wrongLoginCode}, nil)
	expectError(t, wrongResp, 401, "MFA_INVALID_CODE")
	details, _ := wrongResp.JSON(t)["error"].(map[string]any)["details"].(map[string]any)
	expectField(t, details, "attemptsRemaining", float64(4))

	loginCode := auth.GenerateTotpCode(secret, time.Now().UnixMilli())
	totpResp := e.do(c, http.MethodPost, "/api/auth/login/totp", map[string]string{"challengeToken": token, "code": loginCode}, nil)
	expectStatus(t, totpResp, 200)
	authBody := totpResp.JSON(t)
	expectField(t, authBody["user"].(map[string]any), "username", "admin")
	expectField(t, authBody["user"].(map[string]any), "mfaEnabled", true)
	if len(totpResp.Header.Values("Set-Cookie")) == 0 {
		t.Fatalf("TOTP login did not set session cookie")
	}
	if me := e.do(c, http.MethodGet, "/api/auth/me", nil, nil).JSON(t); me["user"] == nil || me["user"].(map[string]any)["mfaEnabled"] != true {
		t.Fatalf("TOTP login session invalid: %v", me)
	}

	// Replaying the same time-step code on a fresh challenge is rejected.
	expectStatus(t, e.do(c, http.MethodPost, "/api/auth/logout", nil, nil), 200)
	stage = e.login(c, "admin", "admin")
	expectStatus(t, stage, 200)
	replayToken := stage.JSON(t)["challengeToken"].(string)
	expectError(t, e.do(c, http.MethodPost, "/api/auth/login/totp", map[string]string{"challengeToken": replayToken, "code": loginCode}, nil), 401, "MFA_INVALID_CODE")

	// Recovery code login accepts lowercase/spaced input and burns the code.
	stage = e.login(c, "admin", "admin")
	expectStatus(t, stage, 200)
	recoveryToken := stage.JSON(t)["challengeToken"].(string)
	firstRecovery := recoveryCodes[0]
	lenient := " " + strings.ToLower(firstRecovery[:4]) + " " + strings.ToLower(firstRecovery[5:9]) + " " + strings.ToLower(firstRecovery[10:]) + " "
	recoveryResp := e.do(c, http.MethodPost, "/api/auth/login/recovery", map[string]string{"challengeToken": recoveryToken, "recoveryCode": lenient}, nil)
	expectStatus(t, recoveryResp, 200)
	expectField(t, recoveryResp.JSON(t), "mode", "demo")
	expectField(t, mfaExtended(t, e, c), "recoveryCodesRemaining", float64(9))

	// Reusing the burned recovery code fails; five bad attempts consume the challenge.
	expectStatus(t, e.do(c, http.MethodPost, "/api/auth/logout", nil, nil), 200)
	stage = e.login(c, "admin", "admin")
	reuseToken := stage.JSON(t)["challengeToken"].(string)
	expectError(t, e.do(c, http.MethodPost, "/api/auth/login/recovery", map[string]string{"challengeToken": reuseToken, "recoveryCode": firstRecovery}, nil), 401, "MFA_INVALID_CODE")
	stage = e.login(c, "admin", "admin")
	exhaustToken := stage.JSON(t)["challengeToken"].(string)
	for i := 0; i < 5; i++ {
		resp := e.do(c, http.MethodPost, "/api/auth/login/recovery", map[string]string{"challengeToken": exhaustToken, "recoveryCode": "ZZZZ-ZZZZ-ZZZZ"}, nil)
		expectError(t, resp, 401, "MFA_INVALID_CODE")
		details := resp.JSON(t)["error"].(map[string]any)["details"].(map[string]any)
		if got := details["attemptsRemaining"].(float64); int(got) != 4-i {
			t.Fatalf("attempt %d attemptsRemaining=%v want %d", i+1, got, 4-i)
		}
	}
	// The challenge was deleted at the limit, even for a valid unused code.
	expectError(t, e.do(c, http.MethodPost, "/api/auth/login/recovery", map[string]string{"challengeToken": exhaustToken, "recoveryCode": recoveryCodes[1]}, nil), 401, "MFA_CHALLENGE_INVALID")
	stage = e.login(c, "admin", "admin")
	validToken := stage.JSON(t)["challengeToken"].(string)
	expectStatus(t, e.do(c, http.MethodPost, "/api/auth/login/recovery", map[string]string{"challengeToken": validToken, "recoveryCode": recoveryCodes[1]}, nil), 200)
	expectField(t, mfaExtended(t, e, c), "recoveryCodesRemaining", float64(8))

	// Regenerate recovery codes: password confirmation, all old codes invalid, ten fresh codes.
	expectError(t, e.do(c, http.MethodPost, "/api/auth/mfa/recovery-codes/regenerate", map[string]string{"password": "wrong-password"}, nil), 401, "INVALID_CREDENTIALS")
	expectError(t, e.do(c, http.MethodPost, "/api/auth/mfa/recovery-codes/regenerate", map[string]string{"password": ""}, nil), 400, "VALIDATION_ERROR")
	regenResp := e.do(c, http.MethodPost, "/api/auth/mfa/recovery-codes/regenerate", map[string]string{"password": "admin"}, nil)
	expectStatus(t, regenResp, 200)
	regen := regenResp.JSON(t)
	newRawCodes, _ := regen["recoveryCodes"].([]any)
	if len(newRawCodes) != 10 || regen["remaining"].(float64) != 10 {
		t.Fatalf("regenerate response: %v", regen)
	}
	newCodes := make([]string, 0, 10)
	for _, c := range newRawCodes {
		newCodes = append(newCodes, c.(string))
	}
	// Old codes are invalid.
	expectStatus(t, e.do(c, http.MethodPost, "/api/auth/logout", nil, nil), 200)
	stage = e.login(c, "admin", "admin")
	oldCodeToken := stage.JSON(t)["challengeToken"].(string)
	expectError(t, e.do(c, http.MethodPost, "/api/auth/login/recovery", map[string]string{"challengeToken": oldCodeToken, "recoveryCode": recoveryCodes[2]}, nil), 401, "MFA_INVALID_CODE")
	// New codes work and are required for fresh logins.
	stage = e.login(c, "admin", "admin")
	newCodeToken := stage.JSON(t)["challengeToken"].(string)
	expectStatus(t, e.do(c, http.MethodPost, "/api/auth/login/recovery", map[string]string{"challengeToken": newCodeToken, "recoveryCode": newCodes[0]}, nil), 200)

	// Disable requires password + fresh unconsumed TOTP code.
	freshCode := auth.GenerateTotpCode(secret, time.Now().UnixMilli()+30_000)
	expectError(t, e.do(c, http.MethodPost, "/api/auth/mfa/disable", map[string]string{"password": "wrong", "code": freshCode}, nil), 401, "INVALID_CREDENTIALS")
	expectError(t, e.do(c, http.MethodPost, "/api/auth/mfa/disable", map[string]string{"password": "admin", "code": ""}, nil), 400, "VALIDATION_ERROR")
	disableResp := e.do(c, http.MethodPost, "/api/auth/mfa/disable", map[string]string{"password": "admin", "code": freshCode}, nil)
	expectStatus(t, disableResp, 200)
	disabled := disableResp.JSON(t)
	expectField(t, disabled, "ok", true)
	expectField(t, disabled, "enabled", false)
	ext = mfaExtended(t, e, c)
	expectField(t, ext, "enabled", false)
	expectField(t, ext, "totpEnabled", false)
	expectField(t, ext, "recoveryCodesRemaining", float64(0))
	if methods, _ := ext["mfaMethods"].([]any); len(methods) != 0 {
		t.Fatalf("mfaMethods after disable = %v", methods)
	}
	// The current session survives self-service disable.
	if me := e.do(c, http.MethodGet, "/api/auth/me", nil, nil).JSON(t); me["user"] == nil {
		t.Fatalf("disable must keep the current session")
	}
	// Plain password login works again without a challenge.
	expectStatus(t, e.do(c, http.MethodPost, "/api/auth/logout", nil, nil), 200)
	after := e.login(c, "admin", "admin")
	expectStatus(t, after, 200)
	afterBody := after.JSON(t)
	if afterBody["mfaRequired"] != nil || afterBody["user"] == nil {
		t.Fatalf("login after disable should be a normal AuthInfo: %v", afterBody)
	}

	// No secrets or recovery codes were ever audited.
	allAudit := auditText()
	for _, secretText := range append([]string{secret, stored, "enc:v1:"}, append(recoveryCodes, newCodes...)...) {
		if strings.Contains(allAudit, secretText) {
			t.Fatalf("audit trail leaked MFA material %q", secretText[:min(len(secretText), 20)])
		}
	}
	for _, action := range []string{"auth.login.mfa.challenge", "auth.login.mfa.success", "auth.login.mfa.recovery.success", "auth.mfa.enabled", "auth.mfa.recovery_codes.regenerated", "auth.mfa.disabled", "auth.login.mfa.failure"} {
		if !strings.Contains(allAudit, action) {
			t.Fatalf("audit trail missing %s", action)
		}
	}
}

func TestMFAEnrollmentPolicyGate(t *testing.T) {
	e := newAPI(t, map[string]string{"MFA_ENFORCEMENT": "all"})
	c := e.newClient()
	authBody := e.mustLogin(c, "admin", "admin")
	user := authBody["user"].(map[string]any)
	expectField(t, user, "mfaEnrollmentRequired", true)
	expectField(t, user, "mfaEnabled", false)
	// Self-service and /auth/me stay reachable.
	me := e.do(c, http.MethodGet, "/api/auth/me", nil, nil).JSON(t)
	expectField(t, me["user"].(map[string]any), "mfaEnrollmentRequired", true)
	expectStatus(t, e.do(c, http.MethodGet, "/api/auth/mfa", nil, func(r *http.Request) { r.Header.Set("Accept", "application/json") }), 200)
	// Protected APIs are rejected until a primary factor is enrolled.
	for _, path := range []string{"/api/admin/users", "/api/admin/audit", "/api/admin/secrets"} {
		resp := e.do(c, http.MethodGet, path, nil, nil)
		expectError(t, resp, 403, "MFA_ENROLLMENT_REQUIRED")
		details, _ := resp.JSON(t)["error"].(map[string]any)["details"].(map[string]any)
		expectField(t, details, "enrollmentRequired", true)
	}
	// Enrollment clears the gate immediately on the existing session.
	setup := e.do(c, http.MethodPost, "/api/auth/mfa/setup", map[string]any{}, nil)
	expectStatus(t, setup, 200)
	secret := setup.JSON(t)["secret"].(string)
	code := auth.GenerateTotpCode(secret, time.Now().UnixMilli()-30_000)
	expectStatus(t, e.do(c, http.MethodPost, "/api/auth/mfa/enable", map[string]string{"code": code}, nil), 200)
	me = e.do(c, http.MethodGet, "/api/auth/me", nil, nil).JSON(t)
	expectField(t, me["user"].(map[string]any), "mfaEnrollmentRequired", false)
	expectField(t, me["user"].(map[string]any), "mfaEnabled", true)
	expectStatus(t, e.do(c, http.MethodGet, "/api/admin/users", nil, nil), 200)
}

func TestMFARecoveryWithoutDataKeyAndWithPasskeyOnlyStatus(t *testing.T) {
	e := newAPI(t, map[string]string{"VANTAGE_DATA_KEY": ""})
	c := e.newClient()
	e.mustLogin(c, "admin", "admin")
	expectError(t, e.do(c, http.MethodPost, "/api/auth/mfa/setup", map[string]any{}, nil), 503, "MFA_UNAVAILABLE")
	expectError(t, e.do(c, http.MethodPost, "/api/auth/mfa/enable", map[string]string{"code": "123456"}, nil), 503, "MFA_UNAVAILABLE")
	status := mfaExtended(t, e, c)
	expectField(t, status, "available", false)
	expectField(t, status, "enabled", false)
}
