package httpapi

import (
	"fmt"
	"net/http"

	"vantage/internal/model"
)

type sessionPolicyInput struct {
	IdleMinutes *int `json:"idleMinutes"`
}

// registerSessionRoutes mounts the activity heartbeat and the admin-only inactivity policy.
func (s *Server) registerSessionRoutes() {
	adminOnly := func(h http.HandlerFunc) http.Handler {
		return RequireRole(model.RoleAdmin)(h)
	}
	s.mux.HandleFunc("POST /api/auth/activity", s.handle(s.sessionActivity))
	s.mux.Handle("PUT /api/auth/session-policy", adminOnly(s.handle(s.sessionPolicyUpdate)))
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
