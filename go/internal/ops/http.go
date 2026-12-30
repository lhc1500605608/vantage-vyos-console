package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	Targets     *WolTargetService
	Tailscale   *TailscaleService

	diagnosticGate *auth.LoginRateGate
	wolGate        *auth.LoginRateGate
}

func NewService(diagnostics *DiagnosticsService, wol *WolService, tailscale *TailscaleService, targets ...*WolTargetService) *Service {
	service := &Service{
		Diagnostics:    diagnostics,
		WOL:            wol,
		Tailscale:      tailscale,
		diagnosticGate: auth.NewLoginRateGate(20, 60_000, 5000, "DIAGNOSTIC_RATE_LIMITED", "诊断请求过于频繁，请稍后重试。"),
		wolGate:        auth.NewLoginRateGate(10, 60_000, 5000, "WOL_RATE_LIMITED", "唤醒请求过于频繁，请稍后重试。"),
	}
	if len(targets) > 0 {
		service.Targets = targets[0]
	}
	return service
}

// RegisterRoutes builds the ops services from server configuration and mounts diagnostics,
// Wake-on-LAN (quick wake plus persisted targets), and read-only Tailscale routes.
func RegisterRoutes(srv *httpapi.Server) error {
	if srv == nil {
		return errors.New("ops: nil httpapi server")
	}
	if srv.Config == nil {
		return errors.New("ops: httpapi server has no config")
	}
	if srv.Store == nil || srv.Store.DB() == nil {
		return errors.New("ops: httpapi server has no store")
	}
	cfg := srv.Config
	mode := Mode(cfg.Mode)
	diagnostics := NewDiagnosticsService(DiagnosticsConfig{Mode: mode})
	wol := NewWolService(WolConfig{Mode: mode})
	targets := NewWolTargetService(WolTargetConfig{
		DB:      srv.Store.DB(),
		WOL:     wol,
		Clients: clientDirectoryBindings(srv),
	})
	tailscale := NewTailscaleService(TailscaleConfig{
		Mode:    mode,
		Bin:     cfg.Tailscale.Bin,
		Timeout: time.Duration(cfg.Tailscale.TimeoutMs) * time.Millisecond,
	})
	return NewService(diagnostics, wol, tailscale, targets).RegisterRoutes(srv)
}

// clientDirectoryBindings adapts the router-owned client directory hook. It resolves the hook
// per call so registration order between router and ops does not matter.
func clientDirectoryBindings(srv *httpapi.Server) ClientDirectoryFunc {
	return func(ctx context.Context) ([]ClientBinding, error) {
		if srv == nil || srv.ClientDirectory == nil {
			return nil, errClientDirectoryUnavailable
		}
		clients, err := srv.ClientDirectory(ctx)
		if err != nil {
			return nil, err
		}
		bindings := make([]ClientBinding, 0, len(clients))
		for _, client := range clients {
			bindings = append(bindings, ClientBinding{ID: client.ID, Name: client.Name, MAC: client.MAC, IP: client.IP, Interface: client.Interface})
		}
		return bindings, nil
	}
}

// Register is the integration alias used by the API entrypoint.
func Register(srv *httpapi.Server) error { return RegisterRoutes(srv) }

// RegisterRoutes mounts the diagnostics, Wake-on-LAN, persisted WoL targets, and read-only
// Tailscale endpoints on srv.
func (s *Service) RegisterRoutes(srv *httpapi.Server) error {
	if srv == nil {
		return errors.New("ops: nil httpapi server")
	}
	if s == nil || s.Diagnostics == nil || s.WOL == nil || s.Targets == nil || s.Tailscale == nil {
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
	mux.Handle("GET /api/wol/targets", httpapi.RequireAuth(s.wolTargetsListHandler()))
	mux.Handle("POST /api/wol/targets", operator(s.wolTargetCreateHandler(srv)))
	mux.Handle("PUT /api/wol/targets/{id}", operator(s.wolTargetUpdateHandler(srv)))
	mux.Handle("DELETE /api/wol/targets/{id}", operator(s.wolTargetDeleteHandler(srv)))
	mux.Handle("POST /api/wol/targets/{id}/wake", operator(s.wolTargetWakeHandler(srv)))
	mux.Handle("GET /api/tailscale", httpapi.RequireAuth(s.tailscaleHandler()))
	return nil
}

func opsErrorDetail(err error) string {
	var opsErr *Error
	if errors.As(err, &opsErr) {
		return opsErr.Message
	}
	return "操作失败，请稍后重试。"
}

func wolBroadcastLabel(broadcast *string) string {
	if broadcast != nil && *broadcast != "" {
		return *broadcast
	}
	return "255.255.255.255"
}

func wolTargetAuditLabel(target WolTarget) string {
	return truncateText(target.Name, 80) + " (" + target.MAC + ")"
}

func wolTargetAuditName(input WolTargetInput) string {
	name := trimmedPtr(input.Name)
	if name == "" {
		return "新唤醒设备"
	}
	return truncateText(name, 80)
}

func wolTargetSummary(target WolTarget, action string) string {
	summary := action + "；广播 " + wolBroadcastLabel(target.Broadcast) + ":9"
	if target.ClientName != nil && *target.ClientName != "" {
		summary += "；绑定设备 " + *target.ClientName
	}
	return truncateText(summary, 300)
}

func decodeWolTargetBody(r *http.Request) (WolTargetInput, error) {
	var raw json.RawMessage
	if err := httpapi.DecodeJSON(r, &raw); err != nil {
		return WolTargetInput{}, err
	}
	return DecodeWolTargetInput(raw)
}

func (s *Service) wolTargetsListHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		targets, err := s.Targets.List(r.Context())
		if err != nil {
			writeOpsError(w, err)
			return
		}
		httpapi.WriteJSON(w, http.StatusOK, WolTargetList{Targets: targets})
	}
}

func (s *Service) wolTargetCreateHandler(srv *httpapi.Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		input, err := decodeWolTargetBody(r)
		if err != nil {
			writeOpsError(w, err)
			return
		}
		target, err := s.Targets.Create(r.Context(), input)
		if err != nil {
			srv.AuditResult(r, "wol.target.create", wolTargetAuditName(input), truncateText(opsErrorDetail(err), 300), "failure")
			writeOpsError(w, err)
			return
		}
		srv.AuditResult(r, "wol.target.create", wolTargetAuditLabel(target), wolTargetSummary(target, "新增唤醒设备"), "success")
		httpapi.WriteJSON(w, http.StatusCreated, WolTargetResponse{Target: target})
	}
}

func (s *Service) wolTargetUpdateHandler(srv *httpapi.Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := parseWolTargetID(r.PathValue("id"))
		if err != nil {
			writeOpsError(w, err)
			return
		}
		input, err := decodeWolTargetBody(r)
		if err != nil {
			writeOpsError(w, err)
			return
		}
		target, err := s.Targets.Update(r.Context(), id, input)
		if err != nil {
			srv.AuditResult(r, "wol.target.update", fmt.Sprintf("#%d", id), truncateText(opsErrorDetail(err), 300), "failure")
			writeOpsError(w, err)
			return
		}
		srv.AuditResult(r, "wol.target.update", wolTargetAuditLabel(target), wolTargetSummary(target, "更新唤醒设备"), "success")
		httpapi.WriteJSON(w, http.StatusOK, WolTargetResponse{Target: target})
	}
}

func (s *Service) wolTargetDeleteHandler(srv *httpapi.Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := parseWolTargetID(r.PathValue("id"))
		if err != nil {
			writeOpsError(w, err)
			return
		}
		target, err := s.Targets.Delete(r.Context(), id)
		if err != nil {
			srv.AuditResult(r, "wol.target.delete", fmt.Sprintf("#%d", id), truncateText(opsErrorDetail(err), 300), "failure")
			writeOpsError(w, err)
			return
		}
		srv.AuditResult(r, "wol.target.delete", wolTargetAuditLabel(target), wolTargetSummary(target, "删除唤醒设备"), "success")
		httpapi.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

func (s *Service) wolTargetWakeHandler(srv *httpapi.Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := s.wolGate.Consume(httpapi.ClientIP(r)); err != nil {
			httpapi.WriteError(w, err)
			return
		}
		id, err := parseWolTargetID(r.PathValue("id"))
		if err != nil {
			writeOpsError(w, err)
			return
		}
		target, result, err := s.Targets.Wake(r.Context(), id)
		if err != nil {
			if target.ID != 0 {
				auditTarget := fmt.Sprintf("%s (%s) @ %s:9", truncateText(target.Name, 80), target.MAC, wolBroadcastLabel(target.Broadcast))
				srv.AuditResult(r, "wol.target.wake", auditTarget, truncateText(opsErrorDetail(err), 300), "failure")
			}
			writeOpsError(w, err)
			return
		}
		auditTarget := fmt.Sprintf("%s (%s) @ %s:9", truncateText(target.Name, 80), target.MAC, result.Broadcast)
		srv.AuditResult(r, "wol.target.wake", auditTarget, truncateText(result.Summary, 300), "success")
		httpapi.WriteJSON(w, http.StatusOK, WolTargetWakeResult{Target: target, Result: result})
	}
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
