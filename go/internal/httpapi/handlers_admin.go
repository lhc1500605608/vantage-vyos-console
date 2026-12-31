package httpapi

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"vantage/internal/auth"
	"vantage/internal/model"
)

func (s *Server) registerCoreRoutes() {
	s.registerAuthRoutes()
	s.registerAdminRoutes()
	s.registerOIDCRoutes()
	s.registerClientMetadataRoutes()
}

func (s *Server) registerAdminRoutes() {
	adminOnly := func(h http.HandlerFunc) http.Handler {
		return RequireRole(model.RoleAdmin)(h)
	}

	s.mux.Handle("GET /api/admin/audit", adminOnly(s.handle(s.adminAuditList)))

	s.mux.Handle("GET /api/admin/users", adminOnly(s.handle(s.adminUsersList)))
	s.mux.Handle("POST /api/admin/users", adminOnly(s.handle(s.adminUsersCreate)))
	s.mux.Handle("PUT /api/admin/users/{id}/permissions", adminOnly(s.handle(s.adminUsersUpdatePermissions)))
	s.mux.Handle("POST /api/admin/users/{id}/reset-password", adminOnly(s.handle(s.adminUsersResetPassword)))
	s.mux.Handle("PUT /api/admin/users/{id}/status", adminOnly(s.handle(s.adminUsersStatus)))
	s.mux.Handle("POST /api/admin/users/{id}/reset-mfa", adminOnly(s.handle(s.adminUsersResetMfa)))

	s.mux.Handle("GET /api/admin/secrets", adminOnly(s.handle(s.adminSecretsList)))
	s.mux.Handle("PUT /api/admin/secrets/{name}", adminOnly(s.handle(s.adminSecretUpsert)))
	s.mux.Handle("DELETE /api/admin/secrets/{name}", adminOnly(s.handle(s.adminSecretDelete)))
}

func (s *Server) adminAuditList(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	page, err := positiveIntParam(q.Get("page"), "page", 1, 1_000_000)
	if err != nil {
		return err
	}
	pageSize, err := positiveIntParam(q.Get("pageSize"), "pageSize", 30, 100)
	if err != nil {
		return err
	}
	result, err := s.Trail.List(page, pageSize)
	if err != nil {
		return err
	}
	WriteJSON(w, http.StatusOK, result)
	return nil
}

func permissionAuditDetail(role model.Role, permissions []model.Permission) string {
	if role == model.RoleAdmin {
		return "管理员隐式拥有全部权限"
	}
	if len(permissions) == 0 {
		return "无附加权限"
	}
	sorted := model.SortPermissions(permissions)
	parts := make([]string, 0, len(sorted))
	for _, p := range sorted {
		parts = append(parts, string(p))
	}
	return strings.Join(parts, ", ")
}

func samePermissionSet(a, b []model.Permission) bool {
	sa := model.SortPermissions(a)
	sb := model.SortPermissions(b)
	if len(sa) != len(sb) {
		return false
	}
	for i := range sa {
		if sa[i] != sb[i] {
			return false
		}
	}
	return true
}

func (s *Server) adminUsersList(w http.ResponseWriter, r *http.Request) error {
	users, err := s.Users.List()
	if err != nil {
		return err
	}
	WriteJSON(w, http.StatusOK, map[string]any{"users": users})
	return nil
}

func (s *Server) adminUsersCreate(w http.ResponseWriter, r *http.Request) error {
	var input auth.CreateUserInput
	if err := decodeProfileJSON(r, &input); err != nil {
		return err
	}
	user := UserFromRequest(r)
	created, err := s.Users.Create(input, user)
	if err != nil {
		return err
	}
	s.Audit(r, "user.created", created.Username, truncateRunes("角色 "+string(created.Role)+" · 权限 "+permissionAuditDetail(created.Role, created.Permissions), 300))
	WriteJSON(w, http.StatusCreated, created)
	return nil
}

func (s *Server) adminUsersUpdatePermissions(w http.ResponseWriter, r *http.Request) error {
	id, err := parseUserIDParam(r.PathValue("id"))
	if err != nil {
		return err
	}
	before, err := s.Users.Get(id)
	if err != nil {
		return err
	}
	var input auth.UpdateUserInput
	if err := decodeProfileJSON(r, &input); err != nil {
		return err
	}
	user := UserFromRequest(r)
	updated, err := s.Users.Update(id, input, user)
	if err != nil {
		return err
	}
	if before.Role != updated.Role {
		s.Audit(r, "user.role.updated", updated.Username, "角色 "+string(before.Role)+" → "+string(updated.Role))
	}
	if before.Role != updated.Role || !samePermissionSet(before.Permissions, updated.Permissions) {
		s.Audit(r, "user.permissions.updated", updated.Username, truncateRunes("权限 "+permissionAuditDetail(updated.Role, updated.Permissions), 300))
	}
	if before.DisplayName != updated.DisplayName || before.Email != updated.Email || before.AvatarURL != updated.AvatarURL {
		s.Audit(r, "user.profile.updated", updated.Username, profileChangeDetail(before.DisplayName != updated.DisplayName, before.Email != updated.Email, input.AvatarDataURL))
	}
	WriteJSON(w, http.StatusOK, updated)
	return nil
}

func (s *Server) adminUsersResetPassword(w http.ResponseWriter, r *http.Request) error {
	id, err := parseUserIDParam(r.PathValue("id"))
	if err != nil {
		return err
	}
	target, err := s.Users.Get(id)
	if err != nil {
		return err
	}
	var input auth.ResetPasswordInput
	if err := DecodeJSON(r, &input); err != nil {
		return err
	}
	if err := s.Users.ResetPassword(id, input); err != nil {
		return err
	}
	s.Audit(r, "user.password.reset", target.Username, "管理员重置密码，并撤销该账号的全部会话")
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	return nil
}

func (s *Server) adminUsersStatus(w http.ResponseWriter, r *http.Request) error {
	id, err := parseUserIDParam(r.PathValue("id"))
	if err != nil {
		return err
	}
	before, err := s.Users.Get(id)
	if err != nil {
		return err
	}
	var input auth.StatusInput
	if err := DecodeJSON(r, &input); err != nil {
		return err
	}
	user := UserFromRequest(r)
	updated, err := s.Users.SetStatus(id, input, user)
	if err != nil {
		return err
	}
	if before.Enabled != updated.Enabled {
		action := "user.disabled"
		detail := "账号已停用，并撤销该账号的全部会话"
		if updated.Enabled {
			action = "user.enabled"
			detail = "账号已启用"
		}
		s.Audit(r, action, updated.Username, detail)
	}
	WriteJSON(w, http.StatusOK, updated)
	return nil
}

func (s *Server) adminUsersResetMfa(w http.ResponseWriter, r *http.Request) error {
	id, err := parseUserIDParam(r.PathValue("id"))
	if err != nil {
		return err
	}
	target, err := s.Users.Get(id)
	if err != nil {
		return err
	}
	if _, err := s.MFA.Reset(id, time.Now().UnixMilli()); err != nil {
		return err
	}
	s.WebAuthn.ClearUserChallenges(id)
	user := UserFromRequest(r)
	s.Audit(r, "user.mfa.reset", target.Username,
		"操作人 "+user.DisplayName+" (#"+int64ToString(user.ID)+") 重置多因素认证，清除 TOTP、通行密钥与恢复码并撤销该账号全部会话")
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
	return nil
}

type secretUpsertInput struct {
	Value string `json:"value"`
}

func (s *Server) adminSecretsList(w http.ResponseWriter, r *http.Request) error {
	secrets, err := s.Vault.List()
	if err != nil {
		return err
	}
	WriteJSON(w, http.StatusOK, model.SecretListResult{Available: s.Vault.Available(), Secrets: secrets})
	return nil
}

func (s *Server) adminSecretUpsert(w http.ResponseWriter, r *http.Request) error {
	name := r.PathValue("name")
	if _, err := s.Vault.ValidateName(name); err != nil {
		return err
	}
	var input secretUpsertInput
	if err := DecodeJSON(r, &input); err != nil {
		return err
	}
	if runeLen(input.Value) < 1 {
		return model.NewAppError(400, "VALIDATION_ERROR", "密钥值不能为空。")
	}
	if runeLen(input.Value) > 16384 {
		return model.NewAppError(400, "VALIDATION_ERROR", "密钥值不能超过 16384 个字符。")
	}
	user := UserFromRequest(r)
	result, err := s.Vault.Upsert(name, input.Value, user.ID)
	if err != nil {
		return err
	}
	action := "secret.updated"
	detail := "更新密钥密文（updatedBy=" + int64PtrToString(result.Secret.UpdatedBy) + "），旧值已被覆盖"
	if result.Created {
		action = "secret.created"
		detail = "新建密钥（值已使用 VANTAGE_DATA_KEY 加密，createdBy=" + int64PtrToString(result.Secret.CreatedBy) + "）"
	}
	s.Audit(r, action, name, detail)
	status := http.StatusOK
	if result.Created {
		status = http.StatusCreated
	}
	WriteJSON(w, status, result)
	return nil
}

func (s *Server) adminSecretDelete(w http.ResponseWriter, r *http.Request) error {
	name := r.PathValue("name")
	if _, err := s.Vault.ValidateName(name); err != nil {
		return err
	}
	stacksUsing := []string{}
	if s.SecretUsage != nil {
		stacksUsing = s.SecretUsage(name)
	}
	if len(stacksUsing) > 0 {
		return model.NewAppError(409, "SECRET_IN_USE", "无法删除密钥 "+name+"：仍被 Compose 栈 "+strings.Join(stacksUsing, "、")+" 引用。", map[string]any{"stacks": stacksUsing})
	}
	if _, err := s.Vault.Remove(name); err != nil {
		return err
	}
	s.Audit(r, "secret.deleted", name, "删除密钥密文与元数据；仍引用该密钥的 Compose 栈数量：0")
	WriteJSON(w, http.StatusOK, model.SecretDeleteResult{Ok: true, Name: name})
	return nil
}

var _ = errors.New
