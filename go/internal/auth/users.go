package auth

import (
	"database/sql"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"vantage/internal/model"
	"vantage/internal/store"
)

var usernameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{2,31}$`)

// CreateUserInput is POST /api/admin/users. Nil pointer fields were omitted from the JSON body.
type CreateUserInput struct {
	Username      string    `json:"username"`
	DisplayName   *string   `json:"displayName"`
	Email         *string   `json:"email"`
	AvatarDataURL *string   `json:"avatarDataUrl"`
	Password      string    `json:"password"`
	Role          *string   `json:"role"`
	Permissions   *[]string `json:"permissions"`
}

type UpdateUserInput struct {
	DisplayName   *string   `json:"displayName"`
	Email         *string   `json:"email"`
	AvatarDataURL *string   `json:"avatarDataUrl"`
	Role          *string   `json:"role"`
	Permissions   *[]string `json:"permissions"`
}

type ResetPasswordInput struct {
	Password string `json:"password"`
}

type StatusInput struct {
	Enabled *bool `json:"enabled"`
}

type UserService struct {
	Store *store.Store
	DB    *sql.DB
}

func NewUserService(st *store.Store) *UserService {
	return &UserService{Store: st, DB: st.DB()}
}

type userRow struct {
	ID              int64
	Username        string
	PasswordHash    string
	DisplayName     string
	Email           string
	AvatarUpdatedAt sql.NullInt64
	Role            model.Role
	CreatedAt       int64
	UpdatedAt       sql.NullInt64
	Enabled         int
	TotpEnabled     int
}

func validateUsername(v string) error {
	if utf8.RuneCountInString(v) < 3 {
		return model.NewAppError(400, "VALIDATION_ERROR", "用户名至少需要 3 个字符。")
	}
	if utf8.RuneCountInString(v) > 32 {
		return model.NewAppError(400, "VALIDATION_ERROR", "用户名不能超过 32 个字符。")
	}
	if !usernameRe.MatchString(v) {
		return model.NewAppError(400, "VALIDATION_ERROR", "用户名只能包含字母、数字或 _ . -，且必须以字母或数字开头。")
	}
	return nil
}

func validateDisplayName(v string) (string, error) {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return "", model.NewAppError(400, "VALIDATION_ERROR", "显示名称不能为空。")
	}
	if utf8.RuneCountInString(trimmed) > 64 {
		return "", model.NewAppError(400, "VALIDATION_ERROR", "显示名称不能超过 64 个字符。")
	}
	if hasControlChars(trimmed) {
		return "", model.NewAppError(400, "VALIDATION_ERROR", "显示名称不能包含控制字符。")
	}
	return trimmed, nil
}

func validatePassword(v string) error {
	n := utf8.RuneCountInString(v)
	if n < 12 {
		return model.NewAppError(400, "VALIDATION_ERROR", "密码至少需要 12 个字符。")
	}
	if n > 256 {
		return model.NewAppError(400, "VALIDATION_ERROR", "密码不能超过 256 个字符。")
	}
	return nil
}

func normalizeRequestedPermissions(role model.Role, requested []string) ([]model.Permission, error) {
	allowed := map[model.Permission]bool{}
	for _, p := range model.DefaultPermissionsForRole(role) {
		allowed[p] = true
	}
	for _, p := range model.GrantablePermissionsForRole(role) {
		allowed[p] = true
	}
	out := make([]model.Permission, 0, len(requested))
	for _, raw := range requested {
		if !model.IsPermission(raw) {
			return nil, model.NewAppError(400, "VALIDATION_ERROR", "请求参数无效。")
		}
		p := model.Permission(raw)
		if !allowed[p] {
			return nil, model.NewAppError(400, "VALIDATION_ERROR", "权限 "+raw+" 不能授予给 "+string(role)+" 角色。")
		}
		out = append(out, p)
	}
	return model.SortPermissions(out), nil
}

func requireUserRow(q store.TxCapable, id int64) (*userRow, error) {
	var r userRow
	var role string
	err := q.QueryRow(
		`SELECT u.id, u.username, u.password_hash, u.display_name, u.email, a.updated_at, u.role, u.created_at, u.updated_at, u.enabled, u.totp_enabled
		 FROM users u LEFT JOIN user_avatars a ON a.user_id = u.id WHERE u.id = ?`, id).
		Scan(&r.ID, &r.Username, &r.PasswordHash, &r.DisplayName, &r.Email, &r.AvatarUpdatedAt, &role, &r.CreatedAt, &r.UpdatedAt, &r.Enabled, &r.TotpEnabled)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, model.NewAppError(404, "USER_NOT_FOUND", "用户不存在。")
	}
	if err != nil {
		return nil, err
	}
	r.Role = model.Role(role)
	return &r, nil
}

func countEnabledAdmins(q store.TxCapable) (int64, error) {
	var n int64
	err := q.QueryRow("SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND enabled = 1").Scan(&n)
	return n, err
}

func sessionCount(q store.TxCapable, userID, now int64) (int64, error) {
	var n int64
	err := q.QueryRow("SELECT COUNT(*) AS n FROM sessions WHERE user_id = ? AND expires_at >= ?", userID, now).Scan(&n)
	return n, err
}

func writePermissions(q store.TxCapable, userID int64, permissions []model.Permission, grantedBy *int64, now int64) error {
	if _, err := q.Exec("DELETE FROM user_permissions WHERE user_id = ?", userID); err != nil {
		return err
	}
	for _, p := range model.SortPermissions(permissions) {
		var granted any
		if grantedBy != nil {
			granted = *grantedBy
		}
		if _, err := q.Exec("INSERT INTO user_permissions(user_id, permission, granted_by, granted_at) VALUES(?, ?, ?, ?)", userID, string(p), granted, now); err != nil {
			return err
		}
	}
	return nil
}

func (s *UserService) toManagedUser(row *userRow, now int64) (model.ManagedUser, error) {
	totp := row.TotpEnabled == 1
	facts, err := LoadUserMfaFacts(s.DB, row.ID, &totp)
	if err != nil {
		return model.ManagedUser{}, err
	}
	permissions, err := LoadUserPermissions(s.DB, row.ID, row.Role)
	if err != nil {
		return model.ManagedUser{}, err
	}
	count, err := sessionCount(s.DB, row.ID, now)
	if err != nil {
		return model.ManagedUser{}, err
	}
	out := model.ManagedUser{
		ID:                     row.ID,
		Username:               row.Username,
		DisplayName:            row.DisplayName,
		Email:                  row.Email,
		AvatarURL:              avatarURLFor(row.ID, row.AvatarUpdatedAt),
		Role:                   row.Role,
		Enabled:                row.Enabled == 1,
		Permissions:            permissions,
		CreatedAt:              row.CreatedAt,
		SessionCount:           count,
		MfaEnabled:             facts.MfaEnabled,
		TotpEnabled:            facts.TotpEnabled,
		PasskeyCount:           facts.PasskeyCount,
		RecoveryCodesRemaining: facts.RecoveryCodesRemaining,
	}
	if row.UpdatedAt.Valid {
		v := row.UpdatedAt.Int64
		out.UpdatedAt = &v
	}
	return out, nil
}

func (s *UserService) List() ([]model.ManagedUser, error) {
	now := time.Now().UnixMilli()
	rows, err := s.DB.Query(
		`SELECT u.id, u.username, u.password_hash, u.display_name, u.email, a.updated_at, u.role, u.created_at, u.updated_at, u.enabled, u.totp_enabled
		 FROM users u LEFT JOIN user_avatars a ON a.user_id = u.id ORDER BY u.id`)
	if err != nil {
		return nil, err
	}
	users := []*userRow{}
	for rows.Next() {
		var r userRow
		var role string
		if err := rows.Scan(&r.ID, &r.Username, &r.PasswordHash, &r.DisplayName, &r.Email, &r.AvatarUpdatedAt, &role, &r.CreatedAt, &r.UpdatedAt, &r.Enabled, &r.TotpEnabled); err != nil {
			_ = rows.Close()
			return nil, err
		}
		r.Role = model.Role(role)
		users = append(users, &r)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()
	out := make([]model.ManagedUser, 0, len(users))
	for _, r := range users {
		m, err := s.toManagedUser(r, now)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

func (s *UserService) Get(id int64) (model.ManagedUser, error) {
	row, err := requireUserRow(s.DB, id)
	if err != nil {
		return model.ManagedUser{}, err
	}
	return s.toManagedUser(row, time.Now().UnixMilli())
}

func (s *UserService) Create(input CreateUserInput, actor *model.SessionUser) (model.ManagedUser, error) {
	if err := validateUsername(input.Username); err != nil {
		return model.ManagedUser{}, err
	}
	displayName := input.Username
	if input.DisplayName != nil {
		v, err := validateDisplayName(*input.DisplayName)
		if err != nil {
			return model.ManagedUser{}, err
		}
		displayName = v
	}
	email := ""
	if input.Email != nil {
		v, err := validateEmail(*input.Email)
		if err != nil {
			return model.ManagedUser{}, err
		}
		email = v
	}
	var avatar *AvatarImage
	if input.AvatarDataURL != nil && *input.AvatarDataURL != "" {
		parsed, err := ParseAvatarDataURL(*input.AvatarDataURL)
		if err != nil {
			return model.ManagedUser{}, err
		}
		avatar = parsed
	}
	if err := validatePassword(input.Password); err != nil {
		return model.ManagedUser{}, err
	}
	if input.Role == nil || !model.IsRole(*input.Role) {
		return model.ManagedUser{}, model.NewAppError(400, "VALIDATION_ERROR", "请求参数无效。")
	}
	role := model.Role(*input.Role)
	requested := []string{}
	if input.Permissions == nil {
		for _, p := range model.DefaultPermissionsForRole(role) {
			requested = append(requested, string(p))
		}
	} else {
		requested = *input.Permissions
	}
	validated, err := normalizeRequestedPermissions(role, requested)
	if err != nil {
		return model.ManagedUser{}, err
	}
	effective := validated
	if role == model.RoleAdmin {
		effective = []model.Permission{}
	}
	now := time.Now().UnixMilli()
	passwordHash := HashPassword(input.Password)
	var userID int64
	err = store.Tx(s.DB, func(tx *sql.Tx) error {
		var dupID int64
		err := tx.QueryRow("SELECT id FROM users WHERE lower(username) = lower(?)", input.Username).Scan(&dupID)
		if err == nil {
			return model.NewAppError(409, "USERNAME_EXISTS", "用户名已存在（不区分大小写）。")
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		res, err := tx.Exec(
			`INSERT INTO users(username, password_hash, display_name, email, role, created_at, updated_at, enabled)
			 VALUES(?, ?, ?, ?, ?, ?, ?, 1)`,
			input.Username, passwordHash, displayName, email, string(role), now, now,
		)
		if err != nil {
			return err
		}
		userID, _ = res.LastInsertId()
		grantedBy := actor.ID
		if err := writePermissions(tx, userID, effective, &grantedBy, now); err != nil {
			return err
		}
		if avatar != nil {
			return writeAvatar(tx, userID, avatar, now)
		}
		return nil
	})
	if err != nil {
		var appErr *model.AppError
		if errors.As(err, &appErr) {
			return model.ManagedUser{}, err
		}
		if store.IsUniqueConstraint(err) && strings.Contains(strings.ToLower(err.Error()), "users.username") {
			return model.ManagedUser{}, model.NewAppError(409, "USERNAME_EXISTS", "用户名已存在（不区分大小写）。")
		}
		return model.ManagedUser{}, err
	}
	return s.Get(userID)
}

func (s *UserService) Update(id int64, input UpdateUserInput, actor *model.SessionUser) (model.ManagedUser, error) {
	roleOrPerms := input.Role != nil || input.Permissions != nil
	if !roleOrPerms && input.DisplayName == nil && input.Email == nil && input.AvatarDataURL == nil {
		return model.ManagedUser{}, model.NewAppError(400, "VALIDATION_ERROR", "至少需要提供一个要修改的字段。")
	}
	if input.Role != nil && !model.IsRole(*input.Role) {
		return model.ManagedUser{}, model.NewAppError(400, "VALIDATION_ERROR", "请求参数无效。")
	}
	cleanName, cleanEmail, avatar, avatarSet, err := validateProfileFields(input.DisplayName, input.Email, input.AvatarDataURL)
	if err != nil {
		return model.ManagedUser{}, err
	}
	now := time.Now().UnixMilli()
	err = store.Tx(s.DB, func(tx *sql.Tx) error {
		row, err := requireUserRow(tx, id)
		if err != nil {
			return err
		}
		newRole := row.Role
		roleChanged := false
		if roleOrPerms {
			if input.Role != nil {
				newRole = model.Role(*input.Role)
			}
			roleChanged = newRole != row.Role
			if roleChanged && row.Role == model.RoleAdmin {
				if row.Enabled == 1 {
					n, err := countEnabledAdmins(tx)
					if err != nil {
						return err
					}
					if n <= 1 {
						return model.NewAppError(409, "LAST_ADMIN", "不能降级最后一个启用的管理员账号。")
					}
				}
				if id == actor.ID {
					return model.NewAppError(409, "CANNOT_DEMOTE_SELF", "不能降级当前登录的管理员账号。")
				}
			}
		}
		displayName := row.DisplayName
		if cleanName != nil {
			displayName = *cleanName
		}
		email := row.Email
		if cleanEmail != nil {
			email = *cleanEmail
		}
		if _, err := tx.Exec(
			"UPDATE users SET role = ?, display_name = ?, email = ?, updated_at = ? WHERE id = ?",
			string(newRole), displayName, email, now, row.ID,
		); err != nil {
			return err
		}
		if roleOrPerms {
			var stored []model.Permission
			if newRole == model.RoleAdmin {
				if input.Permissions != nil {
					if _, err := normalizeRequestedPermissions(newRole, *input.Permissions); err != nil {
						return err
					}
				}
				stored = []model.Permission{}
			} else if input.Permissions != nil {
				stored, err = normalizeRequestedPermissions(newRole, *input.Permissions)
				if err != nil {
					return err
				}
			} else if roleChanged {
				defaults := model.DefaultPermissionsForRole(newRole)
				raw := make([]string, 0, len(defaults))
				for _, p := range defaults {
					raw = append(raw, string(p))
				}
				stored, err = normalizeRequestedPermissions(newRole, raw)
				if err != nil {
					return err
				}
			} else {
				stored, err = LoadUserPermissions(tx, row.ID, newRole)
				if err != nil {
					return err
				}
			}
			grantedBy := actor.ID
			if err := writePermissions(tx, row.ID, stored, &grantedBy, now); err != nil {
				return err
			}
		}
		if avatarSet {
			if err := writeAvatar(tx, row.ID, avatar, now); err != nil {
				return err
			}
		}
		if roleChanged {
			return RevokeUserSessions(tx, row.ID)
		}
		return nil
	})
	if err != nil {
		return model.ManagedUser{}, err
	}
	return s.Get(id)
}

func (s *UserService) ResetPassword(id int64, input ResetPasswordInput) error {
	if err := validatePassword(input.Password); err != nil {
		return err
	}
	if _, err := requireUserRow(s.DB, id); err != nil {
		return err
	}
	passwordHash := HashPassword(input.Password)
	now := time.Now().UnixMilli()
	return store.Tx(s.DB, func(tx *sql.Tx) error {
		res, err := tx.Exec("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?", passwordHash, now, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return model.NewAppError(404, "USER_NOT_FOUND", "用户不存在。")
		}
		return RevokeUserSessions(tx, id)
	})
}

func (s *UserService) SetStatus(id int64, input StatusInput, actor *model.SessionUser) (model.ManagedUser, error) {
	if input.Enabled == nil {
		return model.ManagedUser{}, model.NewAppError(400, "VALIDATION_ERROR", "请求参数无效。")
	}
	now := time.Now().UnixMilli()
	err := store.Tx(s.DB, func(tx *sql.Tx) error {
		row, err := requireUserRow(tx, id)
		if err != nil {
			return err
		}
		if !*input.Enabled {
			if row.Enabled != 1 {
				return nil
			}
			if row.Role == model.RoleAdmin {
				n, err := countEnabledAdmins(tx)
				if err != nil {
					return err
				}
				if n <= 1 {
					return model.NewAppError(409, "LAST_ADMIN", "不能停用最后一个启用的管理员账号。")
				}
			}
			if id == actor.ID {
				return model.NewAppError(409, "CANNOT_DISABLE_SELF", "不能停用当前登录的管理员账号。")
			}
			if _, err := tx.Exec("UPDATE users SET enabled = 0, updated_at = ? WHERE id = ?", now, row.ID); err != nil {
				return err
			}
			return RevokeUserSessions(tx, row.ID)
		}
		if row.Enabled != 1 {
			_, err = tx.Exec("UPDATE users SET enabled = 1, updated_at = ? WHERE id = ?", now, row.ID)
			return err
		}
		return nil
	})
	if err != nil {
		return model.ManagedUser{}, err
	}
	return s.Get(id)
}
