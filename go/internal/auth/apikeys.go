package auth

import (
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"unicode/utf8"

	"vantage/internal/model"
	"vantage/internal/store"
)

const (
	// APIKeyTokenPrefix distinguishes Vantage API keys from ingest tokens and session cookies.
	APIKeyTokenPrefix = "vnt_"
	// MaxActiveAPIKeys bounds concurrently usable keys; revoked/expired rows are pruned separately.
	MaxActiveAPIKeys = 50

	apiKeyRandomBytes     = 32 // 256-bit secret; base64url yields 43 characters.
	apiKeyPrefixLen       = len(APIKeyTokenPrefix) + 8
	apiKeyTokenLen        = len(APIKeyTokenPrefix) + 43
	apiKeyNameMaxRunes    = 40
	maxStoredAPIKeys      = 200
	maxAPIKeyLifetimeMs   = int64(10 * 365 * 24 * 60 * 60 * 1000)
	apiKeyLastUsedWriteMs = int64(60_000)
)

// ErrAPIKeyInvalid is deliberately the only authentication failure returned to callers:
// unknown, malformed, revoked, expired and orphaned keys are indistinguishable.
var ErrAPIKeyInvalid = errors.New("api key invalid")

// APIKey is the internal storage row for an API key. tokenHash is never serialized.
type APIKey struct {
	ID          int64
	Name        string
	Prefix      string
	tokenHash   string
	Role        model.Role
	Permissions []model.Permission
	CreatedBy   *int64
	CreatedAt   int64
	LastUsedAt  *int64
	ExpiresAt   *int64
	RevokedAt   *int64
}

// CreateAPIKeyInput is the strict JSON body of POST /api/auth/api-keys.
type CreateAPIKeyInput struct {
	Name        string    `json:"name"`
	Role        *string   `json:"role"`
	Permissions *[]string `json:"permissions"`
	ExpiresAt   *int64    `json:"expiresAt"`
}

// APIKeyAuth is the verified principal plus the creator attribution for audit rows.
type APIKeyAuth struct {
	Key             APIKey
	CreatorID       int64
	CreatorUsername string
	CreatorName     string
}

// APIKeyService owns API key lifecycle and verification.
type APIKeyService struct {
	Store *store.Store
	DB    *sql.DB

	lastUsedMu sync.Mutex
	lastUsed   map[int64]int64
}

func NewAPIKeyService(st *store.Store) (*APIKeyService, error) {
	if st == nil || st.DB() == nil {
		return nil, errors.New("auth: store is required for api keys")
	}
	if err := store.EnsureAPIKeySchema(st.DB()); err != nil {
		return nil, err
	}
	return &APIKeyService{Store: st, DB: st.DB(), lastUsed: map[int64]int64{}}, nil
}

func validateAPIKeyName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", model.NewAppError(400, "VALIDATION_ERROR", "请输入 API 密钥名称。")
	}
	if utf8.RuneCountInString(name) > apiKeyNameMaxRunes {
		return "", model.NewAppError(400, "VALIDATION_ERROR", "API 密钥名称不能超过 40 个字符。")
	}
	if hasControlChars(name) {
		return "", model.NewAppError(400, "VALIDATION_ERROR", "API 密钥名称不能包含控制字符。")
	}
	return name, nil
}

func validateAPIKeyRole(raw *string) (model.Role, error) {
	role := model.RoleViewer
	if raw != nil {
		role = model.Role(strings.TrimSpace(*raw))
	}
	if !model.IsRole(string(role)) {
		return "", model.NewAppError(400, "VALIDATION_ERROR", "API 密钥角色只能是 viewer、operator 或 admin。")
	}
	return role, nil
}

// apiKeyPermissions snapshots the key's grants at creation time. Omitted permissions use the
// role defaults (viewer: none, operator: containers.managed.operate, admin: implicit all).
func apiKeyPermissions(role model.Role, requested *[]string) ([]model.Permission, error) {
	raw := []string{}
	if requested == nil {
		for _, p := range model.DefaultPermissionsForRole(role) {
			raw = append(raw, string(p))
		}
	} else {
		raw = *requested
	}
	validated, err := normalizeRequestedPermissions(role, raw)
	if err != nil {
		return nil, err
	}
	if role == model.RoleAdmin {
		return []model.Permission{}, nil
	}
	if validated == nil {
		return []model.Permission{}, nil
	}
	return validated, nil
}

func apiKeyStatus(k APIKey, now int64) model.APIKeyStatus {
	if k.RevokedAt != nil {
		return model.APIKeyStatusRevoked
	}
	if k.ExpiresAt != nil && *k.ExpiresAt <= now {
		return model.APIKeyStatusExpired
	}
	return model.APIKeyStatusActive
}

func (k APIKey) metadata(now int64) model.APIKeyMetadata {
	perms := append([]model.Permission{}, k.Permissions...)
	if perms == nil {
		perms = []model.Permission{}
	}
	return model.APIKeyMetadata{
		ID:          k.ID,
		Name:        k.Name,
		Prefix:      k.Prefix,
		Role:        k.Role,
		Permissions: perms,
		CreatedBy:   k.CreatedBy,
		CreatedAt:   k.CreatedAt,
		LastUsedAt:  k.LastUsedAt,
		ExpiresAt:   k.ExpiresAt,
		RevokedAt:   k.RevokedAt,
		Status:      apiKeyStatus(k, now),
	}
}

func nullInt64Ptr(v sql.NullInt64) *int64 {
	if !v.Valid {
		return nil
	}
	n := v.Int64
	return &n
}

func decodeAPIKeyPermissions(raw string) []model.Permission {
	out := []model.Permission{}
	if raw == "" {
		return out
	}
	var list []string
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return out
	}
	for _, p := range list {
		if model.IsPermission(p) {
			out = append(out, model.Permission(p))
		}
	}
	return model.SortPermissions(out)
}

const apiKeyColumns = `id, name, prefix, token_hash, role, permissions_json, created_by, created_at, last_used_at, expires_at, revoked_at`

func scanAPIKey(scanner interface{ Scan(dest ...any) error }) (APIKey, error) {
	var k APIKey
	var role, permissionsJSON string
	var createdBy, lastUsed, expiresAt, revokedAt sql.NullInt64
	if err := scanner.Scan(&k.ID, &k.Name, &k.Prefix, &k.tokenHash, &role, &permissionsJSON, &createdBy, &k.CreatedAt, &lastUsed, &expiresAt, &revokedAt); err != nil {
		return k, err
	}
	k.Role = model.Role(role)
	k.Permissions = decodeAPIKeyPermissions(permissionsJSON)
	k.CreatedBy = nullInt64Ptr(createdBy)
	k.LastUsedAt = nullInt64Ptr(lastUsed)
	k.ExpiresAt = nullInt64Ptr(expiresAt)
	k.RevokedAt = nullInt64Ptr(revokedAt)
	return k, nil
}

func getAPIKey(q store.TxCapable, id int64) (APIKey, error) {
	return scanAPIKey(q.QueryRow("SELECT "+apiKeyColumns+" FROM api_keys WHERE id = ?", id))
}

// List returns every stored key (active, expired and revoked) with secrets stripped.
func (s *APIKeyService) List(now int64) ([]model.APIKeyMetadata, error) {
	rows, err := s.DB.Query("SELECT " + apiKeyColumns + " FROM api_keys ORDER BY CASE WHEN revoked_at IS NULL THEN 0 ELSE 1 END, id DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.APIKeyMetadata, 0)
	for rows.Next() {
		k, err := scanAPIKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k.metadata(now))
	}
	return out, rows.Err()
}

// Create mints a 256-bit token, stores only its SHA-256 digest and prefix, and returns the
// plaintext token exactly once so the HTTP layer can write it to the creation response.
func (s *APIKeyService) Create(input CreateAPIKeyInput, actor *model.SessionUser, now int64) (model.APIKeyCreateResult, error) {
	if actor == nil || actor.ID <= 0 {
		return model.APIKeyCreateResult{}, model.NewAppError(401, "UNAUTHENTICATED", "请先登录控制台。")
	}
	if actor.Role != model.RoleAdmin {
		return model.APIKeyCreateResult{}, model.NewAppError(403, "FORBIDDEN", "当前账号没有执行此操作的权限。")
	}
	name, err := validateAPIKeyName(input.Name)
	if err != nil {
		return model.APIKeyCreateResult{}, err
	}
	role, err := validateAPIKeyRole(input.Role)
	if err != nil {
		return model.APIKeyCreateResult{}, err
	}
	permissions, err := apiKeyPermissions(role, input.Permissions)
	if err != nil {
		return model.APIKeyCreateResult{}, err
	}
	permissionsJSON, err := json.Marshal(permissions)
	if err != nil {
		return model.APIKeyCreateResult{}, err
	}
	var expiresArg any
	if input.ExpiresAt != nil {
		if *input.ExpiresAt <= now {
			return model.APIKeyCreateResult{}, model.NewAppError(400, "VALIDATION_ERROR", "API 密钥过期时间必须晚于当前时间。")
		}
		if *input.ExpiresAt-now > maxAPIKeyLifetimeMs {
			return model.APIKeyCreateResult{}, model.NewAppError(400, "VALIDATION_ERROR", "API 密钥有效期不能超过 10 年。")
		}
		expiresArg = *input.ExpiresAt
	}

	var id int64
	var token string
	err = store.Tx(s.DB, func(tx *sql.Tx) error {
		var dupID int64
		err := tx.QueryRow("SELECT id FROM api_keys WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) AND lower(name) = lower(?) LIMIT 1", now, name).Scan(&dupID)
		if err == nil {
			return model.NewAppError(409, "API_KEY_NAME_EXISTS", "已存在同名的有效 API 密钥，请更换名称。")
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var active, total int64
		if err := tx.QueryRow("SELECT COUNT(*) FROM api_keys WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)", now).Scan(&active); err != nil {
			return err
		}
		if active >= int64(MaxActiveAPIKeys) {
			return model.NewAppError(409, "API_KEY_LIMIT_REACHED", "有效 API 密钥数量已达上限（50 个），请先撤销不再使用的密钥。")
		}
		if err := tx.QueryRow("SELECT COUNT(*) FROM api_keys").Scan(&total); err != nil {
			return err
		}
		if total >= maxStoredAPIKeys {
			prune := total - maxStoredAPIKeys + 1
			if _, err := tx.Exec(
				`DELETE FROM api_keys WHERE id IN (
					SELECT id FROM api_keys
					WHERE revoked_at IS NOT NULL OR (expires_at IS NOT NULL AND expires_at <= ?)
					ORDER BY COALESCE(revoked_at, expires_at) ASC, id ASC LIMIT ?
				)`, now, prune,
			); err != nil {
				return err
			}
		}
		var prefix string
		for attempt := 0; attempt < 5; attempt++ {
			raw, err := randomToken(apiKeyRandomBytes)
			if err != nil {
				return err
			}
			candidate := APIKeyTokenPrefix + raw
			candidatePrefix := candidate[:apiKeyPrefixLen]
			var exists int
			err = tx.QueryRow("SELECT 1 FROM api_keys WHERE prefix = ?", candidatePrefix).Scan(&exists)
			if errors.Is(err, sql.ErrNoRows) {
				token, prefix = candidate, candidatePrefix
				break
			}
			if err != nil {
				return err
			}
		}
		if token == "" {
			return errors.New("auth: could not allocate a unique api key prefix")
		}
		res, err := tx.Exec(
			`INSERT INTO api_keys(name, prefix, token_hash, role, permissions_json, created_by, created_at, expires_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
			name, prefix, HashToken(token), string(role), string(permissionsJSON), actor.ID, now, expiresArg,
		)
		if err != nil {
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	if err != nil {
		if store.IsUniqueConstraint(err) {
			return model.APIKeyCreateResult{}, model.NewAppError(409, "API_KEY_CONFLICT", "API 密钥生成冲突，请重试。")
		}
		return model.APIKeyCreateResult{}, err
	}
	created, err := getAPIKey(s.DB, id)
	if err != nil {
		return model.APIKeyCreateResult{}, err
	}
	return model.APIKeyCreateResult{APIKey: created.metadata(now), Token: token}, nil
}

// Revoke marks a key revoked immediately. Revoking an already revoked key is idempotent and
// reports changed=false so the audit trail records the transition only once.
func (s *APIKeyService) Revoke(id int64, actor *model.SessionUser, now int64) (model.APIKeyMetadata, bool, error) {
	if actor == nil || actor.ID <= 0 {
		return model.APIKeyMetadata{}, false, model.NewAppError(401, "UNAUTHENTICATED", "请先登录控制台。")
	}
	if actor.Role != model.RoleAdmin {
		return model.APIKeyMetadata{}, false, model.NewAppError(403, "FORBIDDEN", "当前账号没有执行此操作的权限。")
	}
	var out APIKey
	changed := false
	err := store.Tx(s.DB, func(tx *sql.Tx) error {
		k, err := getAPIKey(tx, id)
		if errors.Is(err, sql.ErrNoRows) {
			return model.NewAppError(404, "API_KEY_NOT_FOUND", "API 密钥不存在。")
		}
		if err != nil {
			return err
		}
		if k.RevokedAt == nil {
			revokedAt := now
			if _, err := tx.Exec("UPDATE api_keys SET revoked_at = ?, revoked_by = ? WHERE id = ?", revokedAt, actor.ID, id); err != nil {
				return err
			}
			k.RevokedAt = &revokedAt
			changed = true
		}
		out = k
		return nil
	})
	if err != nil {
		return model.APIKeyMetadata{}, false, err
	}
	return out.metadata(now), changed, nil
}

// touchLastUsed persists last_used_at at most once per key per minute. Failures are ignored:
// usage telemetry must never break authentication.
func (s *APIKeyService) touchLastUsed(id, now int64) {
	s.lastUsedMu.Lock()
	if last := s.lastUsed[id]; last != 0 && now-last < apiKeyLastUsedWriteMs {
		s.lastUsedMu.Unlock()
		return
	}
	if len(s.lastUsed) >= 512 {
		for existing := range s.lastUsed {
			if existing != id {
				delete(s.lastUsed, existing)
			}
		}
	}
	s.lastUsed[id] = now
	s.lastUsedMu.Unlock()
	if _, err := s.DB.Exec("UPDATE api_keys SET last_used_at = ? WHERE id = ? AND revoked_at IS NULL", now, id); err != nil {
		s.lastUsedMu.Lock()
		if s.lastUsed[id] == now {
			delete(s.lastUsed, id)
		}
		s.lastUsedMu.Unlock()
	}
}

// Authenticate verifies a raw API key. The lookup uses the non-secret prefix; the SHA-256
// digest is then compared in constant time. Any failure maps to ErrAPIKeyInvalid.
func (s *APIKeyService) Authenticate(token string, now int64) (*APIKeyAuth, error) {
	if len(token) != apiKeyTokenLen || !strings.HasPrefix(token, APIKeyTokenPrefix) {
		return nil, ErrAPIKeyInvalid
	}
	for i := len(APIKeyTokenPrefix); i < len(token); i++ {
		c := token[i]
		base64url := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !base64url {
			return nil, ErrAPIKeyInvalid
		}
	}
	row, err := scanAPIKey(s.DB.QueryRow("SELECT "+apiKeyColumns+" FROM api_keys WHERE prefix = ?", token[:apiKeyPrefixLen]))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAPIKeyInvalid
	}
	if err != nil {
		return nil, err
	}
	computed := HashToken(token)
	if subtle.ConstantTimeCompare([]byte(computed), []byte(row.tokenHash)) != 1 {
		return nil, ErrAPIKeyInvalid
	}
	if row.RevokedAt != nil || (row.ExpiresAt != nil && *row.ExpiresAt <= now) {
		return nil, ErrAPIKeyInvalid
	}
	if row.CreatedBy == nil {
		return nil, ErrAPIKeyInvalid
	}
	var creatorID int64
	var creatorUsername, creatorName, creatorRole string
	var enabled int
	err = s.DB.QueryRow("SELECT id, username, display_name, role, enabled FROM users WHERE id = ?", *row.CreatedBy).Scan(&creatorID, &creatorUsername, &creatorName, &creatorRole, &enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAPIKeyInvalid
	}
	if err != nil {
		return nil, err
	}
	// Offboarding the creator (disable or demotion from admin) invalidates every key they
	// minted. The key's own role and permissions stay a creation-time snapshot.
	if enabled != 1 || model.Role(creatorRole) != model.RoleAdmin {
		return nil, ErrAPIKeyInvalid
	}
	s.touchLastUsed(row.ID, now)
	return &APIKeyAuth{Key: row, CreatorID: creatorID, CreatorUsername: creatorUsername, CreatorName: creatorName}, nil
}
