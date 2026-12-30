package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"vantage/internal/auth"
	"vantage/internal/model"
)

// maxProfileBody leaves room for a base64-encoded 2 MiB avatar plus the other profile fields.
const maxProfileBody = 4 << 20

// decodeProfileJSON is DecodeJSON with a larger bounded body for profile updates that may carry an avatar.
func decodeProfileJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxProfileBody+1))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return model.NewAppError(413, "PAYLOAD_TOO_LARGE", "请求体超过大小限制。")
		}
		return model.NewAppError(400, "INVALID_REQUEST", "请求体或内容编码无效。")
	}
	if len(data) > maxProfileBody {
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

func profileChangeDetail(nameChanged, emailChanged bool, avatarDataURL *string) string {
	parts := make([]string, 0, 3)
	if nameChanged {
		parts = append(parts, "显示名称")
	}
	if emailChanged {
		parts = append(parts, "邮箱")
	}
	if avatarDataURL != nil {
		if *avatarDataURL == "" {
			parts = append(parts, "移除头像")
		} else {
			parts = append(parts, "头像")
		}
	}
	if len(parts) == 0 {
		return "无变更"
	}
	return "已更新" + strings.Join(parts, "、")
}

func (s *Server) updateOwnProfile(w http.ResponseWriter, r *http.Request) error {
	user := UserFromRequest(r)
	if user == nil {
		return model.NewAppError(401, "UNAUTHENTICATED", "请先登录控制台。")
	}
	var input auth.UpdateProfileInput
	if err := decodeProfileJSON(r, &input); err != nil {
		return err
	}
	if err := s.Users.UpdateProfile(user.ID, input); err != nil {
		return err
	}
	updated, err := s.Auth.BuildSessionUser(user.ID)
	if err != nil {
		return err
	}
	if updated == nil {
		return model.NewAppError(404, "USER_NOT_FOUND", "用户不存在。")
	}
	// Audit only which fields changed; display name/email values and image bytes never enter the audit log.
	s.Audit(r, "auth.profile.updated", user.Username, profileChangeDetail(input.DisplayName != nil, input.Email != nil, input.AvatarDataURL))
	WriteJSON(w, http.StatusOK, updated)
	return nil
}

func (s *Server) userAvatar(w http.ResponseWriter, r *http.Request) error {
	viewer := UserFromRequest(r)
	if viewer == nil {
		return model.NewAppError(401, "UNAUTHENTICATED", "请先登录控制台。")
	}
	id, err := parseUserIDParam(r.PathValue("id"))
	if err != nil {
		return err
	}
	if viewer.ID != id && viewer.Role != model.RoleAdmin {
		const message = "当前账号没有执行此操作的权限。"
		s.deny(r, message)
		return model.NewAppError(403, "FORBIDDEN", message)
	}
	avatar, err := auth.LoadUserAvatar(s.Store.DB(), id)
	if err != nil {
		return err
	}
	if avatar == nil {
		return model.NewAppError(404, "AVATAR_NOT_FOUND", "该用户尚未设置头像。")
	}
	h := w.Header()
	h.Set("Content-Type", avatar.Mime)
	h.Set("Content-Length", strconv.Itoa(len(avatar.Data)))
	h.Set("Cache-Control", "private, no-store, max-age=0")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Disposition", "inline")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(avatar.Data)
	}
	return nil
}
