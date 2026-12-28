package ops

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"vantage/internal/auth"
	"vantage/internal/httpapi"
	"vantage/internal/model"
)

// Service bundles the operations domain services with per-instance HTTP rate gates.
type Service struct {
	Diagnostics *DiagnosticsService
	WOL         *WolService
	Tailscale   *TailscaleService

	diagnosticGate *auth.LoginRateGate
	wolGate        *auth.LoginRateGate
}

func NewService(diagnostics *DiagnosticsService, wol *WolService, tailscale *TailscaleService) *Service {
	return &Service{
		Diagnostics:    diagnostics,
		WOL:            wol,
		Tailscale:      tailscale,
		diagnosticGate: auth.NewLoginRateGate(20, 60_000, 5000, "DIAGNOSTIC_RATE_LIMITED", "诊断请求过于频繁，请稍后重试。"),
		wolGate:        auth.NewLoginRateGate(10, 60_000, 5000, "WOL_RATE_LIMITED", "唤醒请求过于频繁，请稍后重试。"),
	}
}

// RegisterRoutes builds the ops services from server configuration and mounts all six routes.
func RegisterRoutes(srv *httpapi.Server) error {
	if srv == nil {
		return errors.New("ops: nil httpapi server")
	}
	if srv.Config == nil {
		return errors.New("ops: httpapi server has no config")
	}
	cfg := srv.Config
	mode := Mode(cfg.Mode)
	diagnostics := NewDiagnosticsService(DiagnosticsConfig{Mode: mode})
	wol := NewWolService(WolConfig{Mode: mode})
	tailscale := NewTailscaleService(TailscaleConfig{
		Mode:    mode,
		Bin:     cfg.Tailscale.Bin,
		Timeout: time.Duration(cfg.Tailscale.TimeoutMs) * time.Millisecond,
	})
	return NewService(diagnostics, wol, tailscale).RegisterRoutes(srv)
}

// Register is the integration alias used by the API entrypoint.
func Register(srv *httpapi.Server) error { return RegisterRoutes(srv) }

// RegisterRoutes mounts the diagnostics, Wake-on-LAN, and read-only Tailscale endpoints on srv.
func (s *Service) RegisterRoutes(srv *httpapi.Server) error {
	if srv == nil {
		return errors.New("ops: nil httpapi server")
	}
	if s == nil || s.Diagnostics == nil || s.WOL == nil || s.Tailscale == nil {
		return errors.New("ops: incomplete service set")
	}
	if s.diagnosticGate == nil {
		s.diagnosticGate = auth.NewLoginRateGate(20, 60_000, 5000, "DIAGNOSTIC_RATE_LIMITED", "诊断请求过于频繁，请稍后重试。")
	}
	if s.wolGate == nil {
		s.wolGate = auth.NewLoginRateGate(10, 60_000, 5000, "WOL_RATE_LIMITED", "唤醒请求过于频繁，请稍后重试。")
	}
	operator := httpapi.RequireRole(model.RoleAdmin, model.RoleOperator)
	mux := srv.Mux()
	mux.Handle("POST /api/diagnostics/ping", operator(s.diagnosticHandler(srv, DiagnosticPing)))
	mux.Handle("POST /api/diagnostics/traceroute", operator(s.diagnosticHandler(srv, DiagnosticTraceroute)))
	mux.Handle("POST /api/diagnostics/dns", operator(s.diagnosticHandler(srv, DiagnosticDNS)))
	mux.Handle("POST /api/diagnostics/tcp", operator(s.diagnosticHandler(srv, DiagnosticTCP)))
	mux.Handle("POST /api/tools/wol", operator(s.wolHandler(srv)))
	mux.Handle("GET /api/tailscale", httpapi.RequireAuth(s.tailscaleHandler()))
	return nil
}

func writeOpsError(w http.ResponseWriter, err error) {
	var opsErr *Error
	if errors.As(err, &opsErr) {
		httpapi.WriteError(w, &model.AppError{Status: opsErr.Status, Code: opsErr.Code, Message: opsErr.Message, Details: opsErr.Details})
		return
	}
	httpapi.WriteError(w, err)
}

func (s *Service) diagnosticHandler(srv *httpapi.Server, kind DiagnosticKind) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := s.diagnosticGate.Consume(httpapi.ClientIP(r)); err != nil {
			httpapi.WriteError(w, err)
			return
		}
		var raw json.RawMessage
		if err := httpapi.DecodeJSON(r, &raw); err != nil {
			httpapi.WriteError(w, err)
			return
		}
		result, err := s.Diagnostics.Dispatch(r.Context(), string(kind), raw)
		if err != nil {
			writeOpsError(w, err)
			return
		}
		outcome := "failure"
		if result.OK {
			outcome = "success"
		}
		origin := "控制台主机实测"
		if result.Simulated {
			origin = "演示模拟"
		}
		srv.AuditResult(r, "diagnostics."+string(kind), result.Target, truncateRunes(origin+" · "+result.Summary, 300), outcome)
		httpapi.WriteJSON(w, http.StatusOK, result)
	}
}

func (s *Service) wolHandler(srv *httpapi.Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := s.wolGate.Consume(httpapi.ClientIP(r)); err != nil {
			httpapi.WriteError(w, err)
			return
		}
		var raw json.RawMessage
		if err := httpapi.DecodeJSON(r, &raw); err != nil {
			httpapi.WriteError(w, err)
			return
		}
		result, err := s.WOL.Dispatch(r.Context(), raw)
		if err != nil {
			writeOpsError(w, err)
			return
		}
		target := result.MAC + " @ " + result.Broadcast + ":9"
		srv.AuditResult(r, "tools.wol", target, truncateRunes(result.Summary, 300), "success")
		httpapi.WriteJSON(w, http.StatusOK, result)
	}
}

func (s *Service) tailscaleHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := httpapi.UserFromRequest(r)
		if user == nil {
			httpapi.WriteError(w, model.NewAppError(401, "UNAUTHENTICATED", "请先登录控制台。"))
			return
		}
		status := s.Tailscale.Status(r.Context())
		httpapi.WriteJSON(w, http.StatusOK, TailscaleForRole(status, user.Role == model.RoleAdmin))
	}
}
