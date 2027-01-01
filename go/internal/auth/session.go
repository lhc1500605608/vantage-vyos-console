package auth

import (
	"database/sql"
	"errors"
	"strconv"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"vantage/internal/config"
	"vantage/internal/model"
	"vantage/internal/store"
)

type Service struct {
	Store  *store.Store
	DB     *sql.DB
	Config *config.Config

	// Runtime override of the idle timeout (minutes). Unset means Config.SessionIdleMinutes applies.
	idleSet atomic.Bool
	idleMin atomic.Int64
}

const (
	// KvSessionIdleMinutes persists the admin-chosen idle timeout across restarts.
	KvSessionIdleMinutes = "session.idle_minutes"
	// MaxSessionIdleMinutes caps the configurable idle timeout at 24 hours.
	MaxSessionIdleMinutes = 1440
	// touchMinGapMs avoids rewriting last_seen_at for every burst of requests.
	touchMinGapMs = 5_000
)

func NewService(st *store.Store, cfg *config.Config) *Service {
	s := &Service{Store: st, DB: st.DB(), Config: cfg}
	if raw, ok, err := st.GetKv(KvSessionIdleMinutes); err == nil && ok {
		if minutes, convErr := strconv.Atoi(raw); convErr == nil && minutes >= 0 && minutes <= MaxSessionIdleMinutes {
			s.idleMin.Store(int64(minutes))
			s.idleSet.Store(true)
		}
	}
	return s
}

// IdleMinutes returns the effective inactivity timeout in minutes (0 = disabled).
func (s *Service) IdleMinutes() int {
	if s.idleSet.Load() {
		return int(s.idleMin.Load())
	}
	if s.Config == nil {
		return 0
	}
	return s.Config.SessionIdleMinutes
}

// SetIdleMinutes validates, persists and applies a new inactivity timeout immediately.
func (s *Service) SetIdleMinutes(minutes int) error {
	if minutes < 0 || minutes > MaxSessionIdleMinutes {
		return model.NewAppError(400, "VALIDATION_ERROR", "空闲超时需在 0（关闭）到 1440 分钟之间。")
	}
	if err := s.Store.SetKv(KvSessionIdleMinutes, strconv.Itoa(minutes)); err != nil {
		return err
	}
	s.idleMin.Store(int64(minutes))
	s.idleSet.Store(true)
	return nil
}

// TTLHours is the absolute session lifetime that always applies regardless of activity.
func (s *Service) TTLHours() int {
	if s.Config == nil {
		return 0
	}
	return s.Config.SessionTTLHours
}

type UserMfaFacts struct {
	TotpEnabled            bool
	PasskeyCount           int64
	RecoveryCodesRemaining int64
	MfaEnabled             bool
}

func LoadUserPermissions(q store.TxCapable, userID int64, role model.Role) ([]model.Permission, error) {
	if role == model.RoleAdmin {
		return append([]model.Permission{}, model.Permissions...), nil
	}
	rows, err := q.Query("SELECT permission FROM user_permissions WHERE user_id = ? ORDER BY permission", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Permission{}
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		if model.IsPermission(p) {
			out = append(out, model.Permission(p))
		}
	}
	return out, rows.Err()
}

func RevokeUserSessions(q store.TxCapable, userID int64) error {
	_, err := q.Exec("DELETE FROM sessions WHERE user_id = ?", userID)
	return err
}

// LoadUserMfaFacts loads TOTP/passkey/recovery facts. Pass totpEnabled when already selected.
func LoadUserMfaFacts(q store.TxCapable, userID int64, totpEnabled *bool) (UserMfaFacts, error) {
	facts := UserMfaFacts{}
	if totpEnabled != nil {
		facts.TotpEnabled = *totpEnabled
	} else {
		var v int
		err := q.QueryRow("SELECT totp_enabled FROM users WHERE id = ?", userID).Scan(&v)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return facts, err
		}
		facts.TotpEnabled = err == nil && v == 1
	}
	if err := q.QueryRow("SELECT COUNT(*) AS n FROM webauthn_credentials WHERE user_id = ?", userID).Scan(&facts.PasskeyCount); err != nil {
		return facts, err
	}
	if err := q.QueryRow("SELECT COUNT(*) AS n FROM mfa_recovery_codes WHERE user_id = ? AND used_at IS NULL", userID).Scan(&facts.RecoveryCodesRemaining); err != nil {
		return facts, err
	}
	facts.MfaEnabled = facts.TotpEnabled || facts.PasskeyCount > 0
	return facts, nil
}

// BuildSessionUser builds the canonical SessionUser from current database state.
func BuildSessionUser(q store.TxCapable, policy model.MfaPolicy, userID int64) (*model.SessionUser, error) {
	var id int64
	var username, displayName, email, role string
	var enabled, totpEnabled int
	var avatarUpdatedAt sql.NullInt64
	err := q.QueryRow(
		`SELECT u.id, u.username, u.display_name, u.email, u.role, u.enabled, u.totp_enabled, a.updated_at
		 FROM users u LEFT JOIN user_avatars a ON a.user_id = u.id WHERE u.id = ?`, userID).
		Scan(&id, &username, &displayName, &email, &role, &enabled, &totpEnabled, &avatarUpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	totp := totpEnabled == 1
	facts, err := LoadUserMfaFacts(q, id, &totp)
	if err != nil {
		return nil, err
	}
	permissions, err := LoadUserPermissions(q, id, model.Role(role))
	if err != nil {
		return nil, err
	}
	isEnabled := enabled == 1
	return &model.SessionUser{
		ID:                    id,
		Username:              username,
		DisplayName:           displayName,
		Email:                 email,
		AvatarURL:             avatarURLFor(id, avatarUpdatedAt),
		Role:                  model.Role(role),
		Enabled:               isEnabled,
		Permissions:           permissions,
		MfaEnabled:            facts.MfaEnabled,
		MfaEnrollmentRequired: model.IsMfaEnrollmentRequired(policy, model.Role(role), permissions, isEnabled, facts.MfaEnabled),
	}, nil
}

func (s *Service) BuildSessionUser(userID int64) (*model.SessionUser, error) {
	return BuildSessionUser(s.DB, s.Config.MfaPolicy, userID)
}

func truncateUTF16(value string, max int) string {
	if utf8.RuneCountInString(value) <= max {
		return value
	}
	runes := []rune(value)
	return string(runes[:max])
}

// VerifyCredentials checks username/password. Unknown users still pay the scrypt cost.
func (s *Service) VerifyCredentials(username, password string) (*model.SessionUser, error) {
	var id int64
	var storedHash string
	var enabled, totpEnabled int
	err := s.DB.QueryRow("SELECT id, password_hash, enabled, totp_enabled FROM users WHERE username = ?", username).Scan(&id, &storedHash, &enabled, &totpEnabled)
	if errors.Is(err, sql.ErrNoRows) {
		VerifyPassword(password, dummyHash)
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !VerifyPassword(password, storedHash) {
		return nil, nil
	}
	if enabled != 1 {
		return nil, nil
	}
	return s.BuildSessionUser(id)
}

// CreateSession stores only the SHA-256 digest of a random 256-bit session token.
func (s *Service) CreateSession(user *model.SessionUser, ip, userAgent string) (string, int64, error) {
	token, err := randomToken(32)
	if err != nil {
		return "", 0, err
	}
	now := time.Now().UnixMilli()
	ttlMs := int64(s.Config.SessionTTLHours) * 3600 * 1000
	expiresAt := now + ttlMs
	if _, err := s.DB.Exec("DELETE FROM sessions WHERE expires_at < ?", now); err != nil {
		return "", 0, err
	}
	var ipVal any
	if ip != "" {
		ipVal = ip
	}
	if _, err := s.DB.Exec(
		"INSERT INTO sessions(token_hash, user_id, created_at, expires_at, ip, user_agent, last_seen_at) VALUES(?, ?, ?, ?, ?, ?, ?)",
		HashToken(token), user.ID, now, expiresAt, ipVal, truncateUTF16(userAgent, 200), now,
	); err != nil {
		return "", 0, err
	}
	return token, expiresAt, nil
}

// ResolveSession loads the user for a raw cookie token; grants/MFA/policy are reloaded every request.
func (s *Service) ResolveSession(token string) (*model.SessionUser, error) {
	if len(token) < 20 {
		return nil, nil
	}
	tokenHash := HashToken(token)
	var userID int64
	var expiresAt, lastSeen int64
	var enabled int
	err := s.DB.QueryRow(
		`SELECT u.id, u.enabled, s.expires_at, COALESCE(s.last_seen_at, 0) FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?`,
		tokenHash,
	).Scan(&userID, &enabled, &expiresAt, &lastSeen)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	now := time.Now().UnixMilli()
	if expiresAt < now || enabled != 1 {
		_, _ = s.DB.Exec("DELETE FROM sessions WHERE token_hash = ?", tokenHash)
		return nil, nil
	}
	// Inactivity timeout. Sessions created before last_seen_at existed (0) get a fresh grace window.
	if idle := int64(s.IdleMinutes()) * 60_000; idle > 0 {
		if lastSeen == 0 {
			s.touchSessionHash(tokenHash, now, 0)
		} else if now-lastSeen > idle {
			_, _ = s.DB.Exec("DELETE FROM sessions WHERE token_hash = ?", tokenHash)
			return nil, nil
		}
	}
	user, err := s.BuildSessionUser(userID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		_, _ = s.DB.Exec("DELETE FROM sessions WHERE token_hash = ?", tokenHash)
		return nil, nil
	}
	return user, nil
}

// TouchSession records real user activity so the inactivity timer restarts. Background polling must
// never call it; only explicit activity pings and user-initiated write requests do.
func (s *Service) TouchSession(token string) {
	if len(token) < 20 {
		return
	}
	s.touchSessionHash(HashToken(token), time.Now().UnixMilli(), touchMinGapMs)
}

func (s *Service) touchSessionHash(tokenHash string, now, minGapMs int64) {
	_, _ = s.DB.Exec(
		"UPDATE sessions SET last_seen_at = ? WHERE token_hash = ? AND (last_seen_at IS NULL OR last_seen_at < ?)",
		now, tokenHash, now-minGapMs,
	)
}

func (s *Service) DestroySession(token string) error {
	if token == "" {
		return nil
	}
	_, err := s.DB.Exec("DELETE FROM sessions WHERE token_hash = ?", HashToken(token))
	return err
}

// ActiveSession is the user-visible summary of one active login session.
// ID is a non-secret 16-hex prefix of token_hash scoped to the owning user.
type ActiveSession struct {
	ID         string `json:"id"`
	CreatedAt  int64  `json:"createdAt"`
	ExpiresAt  int64  `json:"expiresAt"`
	LastSeenAt int64  `json:"lastSeenAt"`
	IP         string `json:"ip"`
	UserAgent  string `json:"userAgent"`
	Current    bool   `json:"current"`
}

func isHex16(s string) bool {
	if len(s) != 16 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// ListUserSessions returns all non-expired active sessions belonging to userID.
func (s *Service) ListUserSessions(userID int64, currentToken string) ([]ActiveSession, error) {
	now := time.Now().UnixMilli()
	_, _ = s.DB.Exec("DELETE FROM sessions WHERE user_id = ? AND expires_at < ?", userID, now)
	if idle := int64(s.IdleMinutes()) * 60_000; idle > 0 {
		_, _ = s.DB.Exec("DELETE FROM sessions WHERE user_id = ? AND last_seen_at > 0 AND ? - last_seen_at > ?", userID, now, idle)
	}
	currentHash := ""
	if len(currentToken) >= 20 {
		currentHash = HashToken(currentToken)
	}
	rows, err := s.DB.Query(
		`SELECT token_hash, created_at, expires_at, COALESCE(last_seen_at, created_at), COALESCE(ip, ''), COALESCE(user_agent, '')
		 FROM sessions WHERE user_id = ? ORDER BY COALESCE(last_seen_at, created_at) DESC, created_at DESC`,
		userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	currentList := []ActiveSession{}
	others := []ActiveSession{}
	for rows.Next() {
		var hash, ip, ua string
		var createdAt, expiresAt, lastSeenAt int64
		if err := rows.Scan(&hash, &createdAt, &expiresAt, &lastSeenAt, &ip, &ua); err != nil {
			return nil, err
		}
		if len(hash) < 16 {
			continue
		}
		item := ActiveSession{
			ID:         hash[:16],
			CreatedAt:  createdAt,
			ExpiresAt:  expiresAt,
			LastSeenAt: lastSeenAt,
			IP:         ip,
			UserAgent:  ua,
			Current:    currentHash != "" && hash == currentHash,
		}
		if item.Current {
			currentList = append(currentList, item)
		} else {
			others = append(others, item)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return append(currentList, others...), nil
}

// RevokeSessionByID revokes one session belonging to userID by its 16-hex ID prefix.
// It refuses to revoke currentToken so interactive users use /api/auth/logout instead.
func (s *Service) RevokeSessionByID(userID int64, sessionID, currentToken string) (bool, error) {
	if !isHex16(sessionID) {
		return false, model.NewAppError(400, "VALIDATION_ERROR", "会话标识无效。")
	}
	if len(currentToken) >= 20 {
		curHash := HashToken(currentToken)
		if len(curHash) >= 16 && curHash[:16] == sessionID {
			return false, model.NewAppError(400, "CURRENT_SESSION", "当前设备会话请通过退出登录结束。")
		}
	}
	res, err := s.DB.Exec("DELETE FROM sessions WHERE user_id = ? AND substr(token_hash, 1, 16) = ?", userID, sessionID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// RevokeOtherSessions revokes every session belonging to userID except currentToken.
func (s *Service) RevokeOtherSessions(userID int64, currentToken string) (int64, error) {
	if len(currentToken) < 20 {
		return 0, model.NewAppError(400, "VALIDATION_ERROR", "当前会话无效。")
	}
	res, err := s.DB.Exec("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?", userID, HashToken(currentToken))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// SeedUsers mirrors server/auth.ts seedUsers. migratedFromDemo is true only on a demo->live transition.
func SeedUsers(st *store.Store, cfg *config.Config, migratedFromDemo bool) error {
	db := st.DB()
	now := time.Now().UnixMilli()
	if cfg.Mode == model.ModeLive {
		bootstrapPassword := cfg.AdminPassword
		envDigest := HashToken("vantage:bootstrap-pw:" + bootstrapPassword)
		return store.Tx(db, func(tx *sql.Tx) error {
			if migratedFromDemo {
				if _, err := tx.Exec("DELETE FROM sessions; DELETE FROM user_permissions; DELETE FROM users; DELETE FROM kv WHERE key = 'auth.bootstrap_password_sha256';"); err != nil {
					return err
				}
			}
			var id int64
			var role string
			var enabled int
			err := tx.QueryRow("SELECT id, role, enabled FROM users WHERE username = ?", cfg.AdminUser).Scan(&id, &role, &enabled)
			if errors.Is(err, sql.ErrNoRows) {
				if _, err := tx.Exec(
					`INSERT INTO users(username, password_hash, display_name, role, created_at, updated_at, enabled)
					 VALUES(?, ?, ?, 'admin', ?, ?, 1)`,
					cfg.AdminUser, HashPassword(bootstrapPassword), "路由器管理员", now, now,
				); err != nil {
					return err
				}
				_, err = tx.Exec(`INSERT OR REPLACE INTO kv(key, value) VALUES('auth.bootstrap_password_sha256', ?)`, envDigest)
				return err
			}
			if err != nil {
				return err
			}
			var lastEnvDigest string
			kvErr := tx.QueryRow("SELECT value FROM kv WHERE key = 'auth.bootstrap_password_sha256'").Scan(&lastEnvDigest)
			if errors.Is(kvErr, sql.ErrNoRows) {
				// First startup after upgrading to digest tracking: record the current env
				// value without clobbering a password/MFA the user already changed in the UI.
				if _, err := tx.Exec(`INSERT OR REPLACE INTO kv(key, value) VALUES('auth.bootstrap_password_sha256', ?)`, envDigest); err != nil {
					return err
				}
				lastEnvDigest = envDigest
			} else if kvErr != nil {
				return kvErr
			}
			envPasswordRotated := lastEnvDigest != envDigest
			if envPasswordRotated {
				if _, err := tx.Exec(
					`UPDATE users
					 SET password_hash = ?, display_name = ?, role = 'admin', enabled = 1, updated_at = ?,
					     totp_secret = NULL, totp_pending_secret = NULL, totp_pending_expires_at = NULL,
					     totp_last_step = NULL, totp_enabled = 0
					 WHERE id = ?`,
					HashPassword(bootstrapPassword), "路由器管理员", now, id,
				); err != nil {
					return err
				}
				for _, stmt := range []string{
					"DELETE FROM mfa_challenges WHERE user_id = ?",
					"DELETE FROM mfa_recovery_codes WHERE user_id = ?",
					"DELETE FROM webauthn_credentials WHERE user_id = ?",
					"DELETE FROM webauthn_action_tokens WHERE user_id = ?",
				} {
					if _, err := tx.Exec(stmt, id); err != nil {
						return err
					}
				}
				if _, err := tx.Exec(`INSERT OR REPLACE INTO kv(key, value) VALUES('auth.bootstrap_password_sha256', ?)`, envDigest); err != nil {
					return err
				}
				if err := RevokeUserSessions(tx, id); err != nil {
					return err
				}
			} else if role != "admin" || enabled != 1 {
				if _, err := tx.Exec("UPDATE users SET role = 'admin', enabled = 1, updated_at = ? WHERE id = ?", now, id); err != nil {
					return err
				}
				if err := RevokeUserSessions(tx, id); err != nil {
					return err
				}
			}
			_, err = tx.Exec("DELETE FROM user_permissions WHERE user_id = ?", id)
			return err
		})
	}
	return store.Tx(db, func(tx *sql.Tx) error {
		for _, account := range cfg.DemoAccounts {
			var id int64
			var existingRole string
			err := tx.QueryRow("SELECT id, role FROM users WHERE username = ?", account.Username).Scan(&id, &existingRole)
			if errors.Is(err, sql.ErrNoRows) {
				res, err := tx.Exec(
					`INSERT INTO users(username, password_hash, display_name, role, created_at, enabled)
					 VALUES(?, ?, ?, ?, ?, 1)`,
					account.Username, HashPassword(account.Password), account.DisplayName, string(account.Role), now,
				)
				if err != nil {
					return err
				}
				id, _ = res.LastInsertId()
				if account.Role != model.RoleAdmin {
					for _, p := range model.DefaultPermissionsForRole(account.Role) {
						if _, err := tx.Exec("INSERT OR IGNORE INTO user_permissions(user_id, permission, granted_by, granted_at) VALUES(?, ?, NULL, ?)", id, string(p), now); err != nil {
							return err
						}
					}
				}
				continue
			}
			if err != nil {
				return err
			}
			// Demo reseeding intentionally leaves all TOTP columns untouched so enrolled demo users keep MFA.
			if _, err := tx.Exec("UPDATE users SET password_hash = ?, display_name = ?, role = ?, enabled = 1 WHERE id = ?",
				HashPassword(account.Password), account.DisplayName, string(account.Role), id); err != nil {
				return err
			}
			if existingRole != string(account.Role) {
				if _, err := tx.Exec("DELETE FROM user_permissions WHERE user_id = ?", id); err != nil {
					return err
				}
				if account.Role != model.RoleAdmin {
					for _, p := range model.DefaultPermissionsForRole(account.Role) {
						if _, err := tx.Exec("INSERT OR IGNORE INTO user_permissions(user_id, permission, granted_by, granted_at) VALUES(?, ?, NULL, ?)", id, string(p), now); err != nil {
							return err
						}
					}
				}
			} else if account.Role == model.RoleAdmin {
				if _, err := tx.Exec("DELETE FROM user_permissions WHERE user_id = ?", id); err != nil {
					return err
				}
			}
		}
		return nil
	})
}
