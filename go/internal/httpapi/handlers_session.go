package httpapi

import (
	"fmt"
	"net/http"

	"vantage/internal/model"
)

type sessionPolicyInput struct {
	IdleMinutes *int `json:"idleMinutes"`
}

// registerSessionRoutes mounts the activity heartbeat, active session management,
// and the admin-only inactivity policy.
func (s *Server) registerSessionRoutes() {
	adminOnly := func(h http.HandlerFunc) http.Handler {
		return RequireRole(model.RoleAdmin)(h)
	}
	s.mux.HandleFunc("POST /api/auth/activity", s.handle(s.sessionActivity))
	s.mux.HandleFunc("GET /api/auth/sessions", s.handle(s.sessionList))
	s.mux.HandleFunc("DELETE /api/auth/sessions/{id}", s.handle(s.sessionRevoke))
	s.mux.HandleFunc("POST /api/auth/sessions/revoke-others", s.handle(s.sessionRevokeOthers))
	s.mux.Handle("PUT /api/auth/session-policy", adminOnly(s.handle(s.sessionPolicyUpdate)))
}

func (s *Server) sessionList(w http.ResponseWriter, r *http.Request) error {
	user := UserFromRequest(r)
	items, err := s.Auth.ListUserSessions(user.ID, sessionTokenFromRequest(r))
	if err != nil {
		return err
	}
	WriteJSON(w, http.StatusOK, map[string]any{"sessions": items})
	return nil
}

func (s *Server) sessionRevoke(w http.ResponseWriter, r *http.Request) error {
	user := UserFromRequest(r)
	id := r.PathValue("id")
	removed, err := s.Auth.RevokeSessionByID(user.ID, id, sessionTokenFromRequest(r))
	if err != nil {
		return err
	}
	if !removed {
		return model.NewAppError(404, "NOT_FOUND", "未找到对应的活跃会话。")
	}
	s.Audit(r, "auth.session.revoked", user.Username, fmt.Sprintf("下线会话 %s", id))
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	return nil
}

func (s *Server) sessionRevokeOthers(w http.ResponseWriter, r *http.Request) error {
	user := UserFromRequest(r)
	removed, err := s.Auth.RevokeOtherSessions(user.ID, sessionTokenFromRequest(r))
	if err != nil {
		return err
	}
	s.Audit(r, "auth.sessions.revoked_others", user.Username, fmt.Sprintf("踢出其他 %d 台设备会话", removed))
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": removed})
	return nil
}

// sessionActivity is sent by the browser only after real user input (mouse, keyboard, touch).
// Background polling never calls it, so an unattended tab still expires on the server.
func (s *Server) sessionActivity(w http.ResponseWriter, r *http.Request) error {
	if token := sessionTokenFromRequest(r); token != "" {
		s.Auth.TouchSession(token)
	}
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "session": s.authInfo(UserFromRequest(r)).Session})
	return nil
}

func (s *Server) sessionPolicyUpdate(w http.ResponseWriter, r *http.Request) error {
	var input sessionPolicyInput
	if err := DecodeJSON(r, &input); err != nil {
		return err
	}
	if input.IdleMinutes == nil {
		return model.NewAppError(400, "VALIDATION_ERROR", "请提供 idleMinutes。")
	}
	before := s.Auth.IdleMinutes()
	if err := s.Auth.SetIdleMinutes(*input.IdleMinutes); err != nil {
		return err
	}
	s.Audit(r, "auth.session_policy.updated", "session.idle", fmt.Sprintf("空闲超时 %s → %s", idleLabel(before), idleLabel(*input.IdleMinutes)))
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "session": s.authInfo(UserFromRequest(r)).Session})
	return nil
}

func idleLabel(minutes int) string {
	if minutes <= 0 {
		return "关闭"
	}
	return fmt.Sprintf("%d 分钟", minutes)
}
