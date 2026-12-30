package auth

import (
	"database/sql"
	"errors"
	"strings"
	"time"

	"vantage/internal/config"
	"vantage/internal/model"
	"vantage/internal/store"
)

const (
	MfaPendingTTLMs         = 10 * 60_000
	MfaChallengeTTLMs       = 5 * 60_000
	MfaMaxChallengeAttempts = 5
	mfaIssuer               = "Vantage"
)

// MFAService implements local TOTP + recovery codes with encrypted secrets and single-use time steps.
type MFAService struct {
	db              *sql.DB
	key             []byte
	policy          model.MfaPolicy
	webauthnEnabled bool
	recovery        *RecoveryService
}

func NewMFA(st *store.Store, cfg *config.Config) (*MFAService, error) {
	key, err := ParseDataKey(cfg.VantageDataKey)
	if err != nil {
		return nil, err
	}
	return &MFAService{db: st.DB(), key: key, policy: cfg.MfaPolicy, webauthnEnabled: cfg.WebAuthn.Enabled, recovery: NewRecoveryService(st.DB())}, nil
}

func (m *MFAService) Available() bool { return m.key != nil }

func mfaUnavailable() error {
	return model.NewAppError(503, "MFA_UNAVAILABLE", "多因素认证暂时不可用：未配置有效的 VANTAGE_DATA_KEY，无法加密、解密或校验 TOTP 配置。请配置正确的数据加密密钥后重试。")
}

func mfaInvalidChallenge() error {
	return model.NewAppError(401, "MFA_CHALLENGE_INVALID", "MFA 验证请求无效或已过期，请重新登录。")
}

func mfaInvalidLoginCode(attemptsRemaining int) error {
	return model.NewAppError(401, "MFA_INVALID_CODE", "动态验证码不正确、已过期或已被使用，请重试。", map[string]any{"attemptsRemaining": attemptsRemaining})
}

func mfaInvalidRecoveryCode(attemptsRemaining int) error {
	return model.NewAppError(401, "MFA_INVALID_CODE", "恢复码不正确或已被使用，请重试。", map[string]any{"attemptsRemaining": attemptsRemaining})
}

func mfaInvalidActionCode() error {
	return model.NewAppError(400, "MFA_INVALID_CODE", "动态验证码不正确、已过期或已被使用，请等待下一个动态码后重试。")
}

func (m *MFAService) encrypt(plaintext string) (string, error) {
	if m.key == nil {
		return "", mfaUnavailable()
	}
	return EncryptSecretWithContext(plaintext, m.key, MFAContext)
}

func (m *MFAService) decrypt(ciphertext string) (string, error) {
	if m.key == nil {
		return "", mfaUnavailable()
	}
	plain, err := DecryptSecretWithContext(ciphertext, m.key, MFAContext)
	if err != nil {
		return "", model.NewAppError(503, "MFA_UNAVAILABLE", "多因素认证配置无法使用当前 VANTAGE_DATA_KEY 解密，请检查数据密钥是否与启用时一致。")
	}
	return plain, nil
}

type mfaUserRow struct {
	ID                   int64
	Username             string
	DisplayName          string
	Role                 model.Role
	Enabled              int
	TotpEnabled          int
	TotpSecret           sql.NullString
	TotpPendingSecret    sql.NullString
	TotpPendingExpiresAt sql.NullInt64
	TotpLastStep         sql.NullInt64
	PasswordHash         sql.NullString
}

func (m *MFAService) findUserPlain(userID int64, withPassword bool) (*mfaUserRow, error) {
	row := m.db.QueryRow(
		`SELECT id, username, display_name, role, enabled, totp_enabled, totp_secret,
		        totp_pending_secret, totp_pending_expires_at, totp_last_step
		 FROM users WHERE id = ?`, userID)
	var u mfaUserRow
	var role string
	if err := row.Scan(&u.ID, &u.Username, &u.DisplayName, &role, &u.Enabled, &u.TotpEnabled, &u.TotpSecret, &u.TotpPendingSecret, &u.TotpPendingExpiresAt, &u.TotpLastStep); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	u.Role = model.Role(role)
	if withPassword {
		if err := m.db.QueryRow("SELECT password_hash FROM users WHERE id = ?", userID).Scan(&u.PasswordHash); err != nil {
			return nil, err
		}
	}
	return &u, nil
}

// CleanupExpired clears expired pending TOTP enrollments and expired challenges.
func (m *MFAService) CleanupExpired(now int64) (int64, error) {
	if _, err := m.db.Exec("UPDATE users SET totp_pending_secret = NULL, totp_pending_expires_at = NULL WHERE totp_enabled = 0 AND totp_pending_expires_at IS NOT NULL AND totp_pending_expires_at <= ?", now); err != nil {
		return 0, err
	}
	res, err := m.db.Exec("DELETE FROM mfa_challenges WHERE expires_at <= ?", now)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (m *MFAService) Status(userID int64) (model.MfaStatus, error) {
	status := model.MfaStatus{Available: m.Available(), Policy: m.policy, MfaMethods: []model.MfaMethod{}}
	var totpEnabled int
	var role string
	var enabled int
	err := m.db.QueryRow("SELECT totp_enabled, role, enabled FROM users WHERE id = ?", userID).Scan(&totpEnabled, &role, &enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return status, nil
	}
	if err != nil {
		return status, err
	}
	totp := totpEnabled == 1
	facts, err := LoadUserMfaFacts(m.db, userID, &totp)
	if err != nil {
		return status, err
	}
	status.Enabled = facts.MfaEnabled
	status.TotpEnabled = facts.TotpEnabled
	status.PasskeyCount = facts.PasskeyCount
	status.RecoveryCodesRemaining = facts.RecoveryCodesRemaining
	status.MfaMethods = methodsFromFacts(facts, m.webauthnEnabled)
	permissions, err := LoadUserPermissions(m.db, userID, model.Role(role))
	if err != nil {
		return status, err
	}
	status.EnrollmentRequired = model.IsMfaEnrollmentRequired(m.policy, model.Role(role), permissions, enabled == 1, facts.MfaEnabled)
	return status, nil
}

// Setup starts or restarts TOTP enrollment. The raw secret is returned once; only ciphertext is persisted.
func (m *MFAService) Setup(userID int64, username string) (model.MfaSetupResult, error) {
	var out model.MfaSetupResult
	if m.key == nil {
		return out, mfaUnavailable()
	}
	row, err := m.findUserPlain(userID, false)
	if err != nil {
		return out, err
	}
	if row == nil {
		return out, model.NewAppError(404, "USER_NOT_FOUND", "用户不存在。")
	}
	if row.TotpEnabled == 1 {
		return out, model.NewAppError(409, "MFA_ALREADY_ENABLED", "多因素认证已启用，如需更换请先停用。")
	}
	secret, err := GenerateTotpSecret()
	if err != nil {
		return out, err
	}
	now := time.Now().UnixMilli()
	expiresAt := now + MfaPendingTTLMs
	ciphertext, err := m.encrypt(secret)
	if err != nil {
		return out, err
	}
	res, err := m.db.Exec("UPDATE users SET totp_pending_secret = ?, totp_pending_expires_at = ?, totp_last_step = NULL WHERE id = ? AND totp_enabled = 0", ciphertext, expiresAt, userID)
	if err != nil {
		return out, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return out, model.NewAppError(409, "MFA_ALREADY_ENABLED", "多因素认证已启用，如需更换请先停用。")
	}
	return model.MfaSetupResult{Secret: secret, OtpauthURI: TOTPURI(mfaIssuer, mfaIssuer+":"+username, secret), ExpiresAt: expiresAt, ServerNow: now}, nil
}

// Enable confirms a pending TOTP enrollment and returns one-time recovery codes when none existed.
func (m *MFAService) Enable(userID int64, code string) (model.MfaEnableResult, error) {
	out := model.MfaEnableResult{Ok: true, Enabled: true}
	if m.key == nil {
		return model.MfaEnableResult{}, mfaUnavailable()
	}
	row, err := m.findUserPlain(userID, false)
	if err != nil {
		return model.MfaEnableResult{}, err
	}
	if row == nil {
		return model.MfaEnableResult{}, model.NewAppError(404, "USER_NOT_FOUND", "用户不存在。")
	}
	if row.TotpEnabled == 1 {
		return model.MfaEnableResult{}, model.NewAppError(409, "MFA_ALREADY_ENABLED", "多因素认证已启用。")
	}
	now := time.Now().UnixMilli()
	if !row.TotpPendingSecret.Valid || !row.TotpPendingExpiresAt.Valid || row.TotpPendingExpiresAt.Int64 <= now {
		if row.TotpPendingSecret.Valid {
			_, _ = m.db.Exec("UPDATE users SET totp_pending_secret = NULL, totp_pending_expires_at = NULL WHERE id = ? AND totp_enabled = 0", userID)
		}
		return model.MfaEnableResult{}, model.NewAppError(400, "MFA_SETUP_EXPIRED", "多因素认证设置已过期，请重新生成二维码。")
	}
	pendingCiphertext := row.TotpPendingSecret.String
	secret, err := m.decrypt(pendingCiphertext)
	if err != nil {
		return model.MfaEnableResult{}, err
	}
	valid, step := VerifyTotp(secret, code, now, nil)
	if !valid {
		return model.MfaEnableResult{}, model.NewAppError(400, "MFA_INVALID_CODE", "动态验证码不正确或已过期，请重新输入。")
	}
	var recoveryCodes []string
	err = store.Tx(m.db, func(tx *sql.Tx) error {
		res, err := tx.Exec(
			`UPDATE users
			 SET totp_secret = ?, totp_enabled = 1, totp_last_step = ?,
			     totp_pending_secret = NULL, totp_pending_expires_at = NULL, updated_at = ?
			 WHERE id = ? AND totp_enabled = 0 AND totp_pending_secret = ?`,
			pendingCiphertext, step, now, userID, pendingCiphertext,
		)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return model.NewAppError(409, "MFA_ALREADY_ENABLED", "多因素认证已启用，请刷新后重试。")
		}
		rec := NewRecoveryService(tx)
		remaining, err := rec.CountRemaining(userID)
		if err != nil {
			return err
		}
		if remaining == 0 {
			recoveryCodes, err = rec.ReplaceCodes(userID, now)
			return err
		}
		return nil
	})
	if err != nil {
		return model.MfaEnableResult{}, err
	}
	if len(recoveryCodes) > 0 {
		out.RecoveryCodes = recoveryCodes
	}
	return out, nil
}

// Disable requires the current password and a fresh TOTP code; keeps the current session.
func (m *MFAService) Disable(userID int64, password, code string) (model.MfaDisableResult, error) {
	out := model.MfaDisableResult{Ok: true}
	if m.key == nil {
		return out, mfaUnavailable()
	}
	row, err := m.findUserPlain(userID, true)
	if err != nil {
		return out, err
	}
	if row == nil {
		return out, model.NewAppError(404, "USER_NOT_FOUND", "用户不存在。")
	}
	if !VerifyPassword(password, row.PasswordHash.String) {
		return out, model.NewAppError(401, "INVALID_CREDENTIALS", "密码不正确。")
	}
	if row.TotpEnabled != 1 || !row.TotpSecret.Valid {
		return out, model.NewAppError(409, "MFA_NOT_ENABLED", "当前账号尚未启用多因素认证。")
	}
	currentCiphertext := row.TotpSecret.String
	secret, err := m.decrypt(currentCiphertext)
	if err != nil {
		return out, err
	}
	now := time.Now().UnixMilli()
	var lastStep *int64
	if row.TotpLastStep.Valid {
		v := row.TotpLastStep.Int64
		lastStep = &v
	}
	valid, _ := VerifyTotp(secret, code, now, lastStep)
	if !valid {
		return out, mfaInvalidActionCode()
	}
	cleared := false
	mfaEnabled := false
	err = store.Tx(m.db, func(tx *sql.Tx) error {
		res, err := tx.Exec(
			`UPDATE users
			 SET totp_secret = NULL, totp_pending_secret = NULL, totp_pending_expires_at = NULL,
			     totp_last_step = NULL, totp_enabled = 0, updated_at = ?
			 WHERE id = ? AND totp_enabled = 1 AND totp_secret = ?`,
			now, userID, currentCiphertext,
		)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 1 {
			if _, err := tx.Exec("DELETE FROM mfa_challenges WHERE user_id = ?", userID); err != nil {
				return err
			}
			falseVal := false
			facts, err := LoadUserMfaFacts(tx, userID, &falseVal)
			if err != nil {
				return err
			}
			mfaEnabled = facts.MfaEnabled
			if !mfaEnabled {
				if err := NewRecoveryService(tx).Clear(userID); err != nil {
					return err
				}
				if _, err := tx.Exec("DELETE FROM webauthn_action_tokens WHERE user_id = ?", userID); err != nil {
					return err
				}
			}
			cleared = true
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	if !cleared {
		return out, model.NewAppError(409, "MFA_NOT_ENABLED", "当前账号尚未启用多因素认证。")
	}
	out.Enabled = mfaEnabled
	return out, nil
}

// Reset clears every TOTP field, passkey, recovery code, challenge and all sessions. Needs no data key.
func (m *MFAService) Reset(userID int64, now int64) (bool, error) {
	reset := false
	err := store.Tx(m.db, func(tx *sql.Tx) error {
		res, err := tx.Exec(
			`UPDATE users
			 SET totp_secret = NULL, totp_pending_secret = NULL, totp_pending_expires_at = NULL,
			     totp_last_step = NULL, totp_enabled = 0, updated_at = ?
			 WHERE id = ?`, now, userID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		for _, stmt := range []string{
			"DELETE FROM mfa_challenges WHERE user_id = ?",
			"DELETE FROM mfa_recovery_codes WHERE user_id = ?",
			"DELETE FROM webauthn_credentials WHERE user_id = ?",
			"DELETE FROM webauthn_action_tokens WHERE user_id = ?",
		} {
			if _, err := tx.Exec(stmt, userID); err != nil {
				return err
			}
		}
		if err := RevokeUserSessions(tx, userID); err != nil {
			return err
		}
		reset = true
		return nil
	})
	return reset, err
}

// CreateChallenge creates an opaque password-stage challenge; only its SHA-256 hash is stored.
func (m *MFAService) CreateChallenge(userID int64, ip string, now int64) (string, int64, error) {
	if _, err := m.CleanupExpired(now); err != nil {
		return "", 0, err
	}
	token, err := randomToken(32)
	if err != nil {
		return "", 0, err
	}
	expiresAt := now + MfaChallengeTTLMs
	var ipVal any
	if ip != "" {
		ipVal = truncateUTF16(ip, 200)
	}
	if _, err := m.db.Exec("INSERT INTO mfa_challenges(token_hash, user_id, created_at, expires_at, attempts, ip) VALUES(?, ?, ?, ?, 0, ?)", HashToken(token), userID, now, expiresAt, ipVal); err != nil {
		return "", 0, err
	}
	return token, expiresAt, nil
}

// RecordMfaChallengeFailure increments the bounded failure accounting; deletes at the limit.
func (m *MFAService) RecordMfaChallengeFailure(tokenHash string) (int, error) {
	if _, err := m.db.Exec("UPDATE mfa_challenges SET attempts = attempts + 1 WHERE token_hash = ?", tokenHash); err != nil {
		return MfaMaxChallengeAttempts, err
	}
	var attempts int
	err := m.db.QueryRow("SELECT attempts FROM mfa_challenges WHERE token_hash = ?", tokenHash).Scan(&attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return MfaMaxChallengeAttempts, nil
	}
	if err != nil {
		return MfaMaxChallengeAttempts, err
	}
	if attempts >= MfaMaxChallengeAttempts {
		_, _ = m.db.Exec("DELETE FROM mfa_challenges WHERE token_hash = ?", tokenHash)
	}
	return attempts, nil
}

// RecordChallengeFailure keeps the Node export name available to sibling modules.
func (m *MFAService) RecordChallengeFailure(tokenHash string) int {
	n, _ := m.RecordMfaChallengeFailure(tokenHash)
	return n
}

type challengeRow struct {
	TokenHash string
	UserID    int64
	ExpiresAt int64
	Attempts  int
}

func (m *MFAService) lookupChallenge(token string, now int64) (*challengeRow, error) {
	if len(token) < 20 || len(token) > 256 {
		return nil, mfaInvalidChallenge()
	}
	cleanupNow := now
	if _, err := m.CleanupExpired(cleanupNow); err != nil {
		return nil, err
	}
	tokenHash := HashToken(token)
	var c challengeRow
	err := m.db.QueryRow("SELECT token_hash, user_id, expires_at, attempts FROM mfa_challenges WHERE token_hash = ?", tokenHash).Scan(&c.TokenHash, &c.UserID, &c.ExpiresAt, &c.Attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, mfaInvalidChallenge()
	}
	if err != nil {
		return nil, err
	}
	if c.ExpiresAt <= now || c.Attempts >= MfaMaxChallengeAttempts {
		_, _ = m.db.Exec("DELETE FROM mfa_challenges WHERE token_hash = ?", tokenHash)
		return nil, mfaInvalidChallenge()
	}
	return &c, nil
}

// VerifyChallenge verifies a login challenge + TOTP code and consumes the time step atomically.
func (m *MFAService) VerifyChallenge(token, code string, now int64) (*model.SessionUser, error) {
	if m.key == nil {
		return nil, mfaUnavailable()
	}
	challenge, err := m.lookupChallenge(token, now)
	if err != nil {
		return nil, err
	}
	user, err := m.findUserPlain(challenge.UserID, false)
	if err != nil {
		return nil, err
	}
	if user == nil || user.Enabled != 1 || user.TotpEnabled != 1 || !user.TotpSecret.Valid {
		_, _ = m.db.Exec("DELETE FROM mfa_challenges WHERE token_hash = ?", challenge.TokenHash)
		return nil, mfaInvalidChallenge()
	}
	secret, err := m.decrypt(user.TotpSecret.String)
	if err != nil {
		return nil, err
	}
	var lastStep *int64
	if user.TotpLastStep.Valid {
		v := user.TotpLastStep.Int64
		lastStep = &v
	}
	valid, step := VerifyTotp(secret, code, now, lastStep)
	consumed := false
	if valid {
		err = store.Tx(m.db, func(tx *sql.Tx) error {
			var enabled int
			var last sql.NullInt64
			err := tx.QueryRow("SELECT totp_enabled, totp_last_step FROM users WHERE id = ?", user.ID).Scan(&enabled, &last)
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			if enabled == 1 && (!last.Valid || last.Int64 < step) {
				res, err := tx.Exec("UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_enabled = 1 AND (totp_last_step IS NULL OR totp_last_step < ?)", step, user.ID, step)
				if err != nil {
					return err
				}
				if n, _ := res.RowsAffected(); n == 1 {
					if _, err := tx.Exec("DELETE FROM mfa_challenges WHERE token_hash = ?", challenge.TokenHash); err != nil {
						return err
					}
					consumed = true
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if !consumed {
		attempts, err := m.RecordMfaChallengeFailure(challenge.TokenHash)
		if err != nil {
			return nil, err
		}
		remaining := MfaMaxChallengeAttempts - attempts
		if remaining < 0 {
			remaining = 0
		}
		return nil, mfaInvalidLoginCode(remaining)
	}
	sessionUser, err := BuildSessionUser(m.db, m.policy, user.ID)
	if err != nil {
		return nil, err
	}
	if sessionUser == nil {
		return nil, mfaInvalidChallenge()
	}
	return sessionUser, nil
}

// VerifyRecoveryChallenge verifies a password-stage challenge with a single-use recovery code.
func (m *MFAService) VerifyRecoveryChallenge(token, recoveryCode string, now int64) (*model.SessionUser, error) {
	challenge, err := m.lookupChallenge(token, now)
	if err != nil {
		return nil, err
	}
	user, err := m.findUserPlain(challenge.UserID, false)
	if err != nil {
		return nil, err
	}
	if user == nil || user.Enabled != 1 {
		_, _ = m.db.Exec("DELETE FROM mfa_challenges WHERE token_hash = ?", challenge.TokenHash)
		return nil, mfaInvalidChallenge()
	}
	totp := user.TotpEnabled == 1
	facts, err := LoadUserMfaFacts(m.db, user.ID, &totp)
	if err != nil {
		return nil, err
	}
	if !facts.MfaEnabled {
		_, _ = m.db.Exec("DELETE FROM mfa_challenges WHERE token_hash = ?", challenge.TokenHash)
		return nil, mfaInvalidChallenge()
	}
	consumed := false
	err = store.Tx(m.db, func(tx *sql.Tx) error {
		ok, err := NewRecoveryService(tx).Consume(user.ID, recoveryCode, now)
		if err != nil {
			return err
		}
		consumed = ok
		if ok {
			_, err = tx.Exec("DELETE FROM mfa_challenges WHERE token_hash = ?", challenge.TokenHash)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if !consumed {
		attempts, err := m.RecordMfaChallengeFailure(challenge.TokenHash)
		if err != nil {
			return nil, err
		}
		remaining := MfaMaxChallengeAttempts - attempts
		if remaining < 0 {
			remaining = 0
		}
		return nil, mfaInvalidRecoveryCode(remaining)
	}
	sessionUser, err := BuildSessionUser(m.db, m.policy, user.ID)
	if err != nil {
		return nil, err
	}
	if sessionUser == nil {
		return nil, mfaInvalidChallenge()
	}
	return sessionUser, nil
}

// RegenerateRecoveryCodes replaces all recovery codes after re-verifying the current password.
func (m *MFAService) RegenerateRecoveryCodes(userID int64, password string) (model.MfaRecoveryCodesResult, error) {
	out := model.MfaRecoveryCodesResult{RecoveryCodes: []string{}}
	row, err := m.findUserPlain(userID, true)
	if err != nil {
		return out, err
	}
	if row == nil {
		return out, model.NewAppError(404, "USER_NOT_FOUND", "用户不存在。")
	}
	if !VerifyPassword(password, row.PasswordHash.String) {
		return out, model.NewAppError(401, "INVALID_CREDENTIALS", "密码不正确。")
	}
	totp := row.TotpEnabled == 1
	facts, err := LoadUserMfaFacts(m.db, userID, &totp)
	if err != nil {
		return out, err
	}
	if !facts.MfaEnabled {
		return out, model.NewAppError(409, "MFA_NOT_ENABLED", "当前账号尚未启用多因素认证，无法生成恢复码。")
	}
	now := time.Now().UnixMilli()
	codes := []string{}
	err = store.Tx(m.db, func(tx *sql.Tx) error {
		var err error
		codes, err = NewRecoveryService(tx).ReplaceCodes(userID, now)
		return err
	})
	if err != nil {
		return out, err
	}
	remaining, err := m.recovery.CountRemaining(userID)
	if err != nil {
		return out, err
	}
	out.RecoveryCodes = codes
	out.Remaining = remaining
	return out, nil
}

// VerifyForAction consumes a fresh TOTP code for a high-risk authenticated action.
func (m *MFAService) VerifyForAction(userID int64, code string, now int64) (int64, error) {
	if m.key == nil {
		return 0, mfaUnavailable()
	}
	user, err := m.findUserPlain(userID, false)
	if err != nil {
		return 0, err
	}
	if user == nil || user.Enabled != 1 {
		return 0, model.NewAppError(401, "UNAUTHENTICATED", "请先登录控制台。")
	}
	if user.TotpEnabled != 1 || !user.TotpSecret.Valid {
		return 0, model.NewAppError(409, "MFA_NOT_ENABLED", "当前账号尚未启用多因素认证。")
	}
	secret, err := m.decrypt(user.TotpSecret.String)
	if err != nil {
		return 0, err
	}
	var lastStep *int64
	if user.TotpLastStep.Valid {
		v := user.TotpLastStep.Int64
		lastStep = &v
	}
	valid, step := VerifyTotp(secret, code, now, lastStep)
	if !valid {
		return 0, mfaInvalidActionCode()
	}
	res, err := m.db.Exec(
		`UPDATE users SET totp_last_step = ?, updated_at = ?
		 WHERE id = ? AND totp_enabled = 1 AND totp_secret = ? AND (totp_last_step IS NULL OR totp_last_step < ?)`,
		step, now, userID, user.TotpSecret.String, step,
	)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return 0, mfaInvalidActionCode()
	}
	return step, nil
}

// TrimCode is a tiny helper for handlers passing untrusted strings.
func TrimCode(v string) string { return strings.TrimSpace(v) }
