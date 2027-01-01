package settings

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"vantage/internal/httpapi"
	"vantage/internal/ipc"
	"vantage/internal/model"
)

// Register builds the settings service from the shared config/store and mounts its routes.
func Register(srv *httpapi.Server) error {
	if srv == nil {
		return errors.New("settings: nil httpapi server")
	}
	if srv.Config == nil {
		return errors.New("settings: httpapi server has no config")
	}
	svc, err := New(srv.Config, srv.Store)
	if err != nil {
		return err
	}
	return svc.Register(srv)
}

// Register mounts GET /api/settings/system (any authenticated user, redacted),
// PUT /api/settings/system (admin) and POST /api/settings/system/proxy/ack (admin).
// Origin / X-Vantage-Client CSRF checks run in httpapi.Server.ServeHTTP.
func (s *Service) Register(srv *httpapi.Server) error {
	if srv == nil {
		return errors.New("settings: nil httpapi server")
	}
	admin := httpapi.RequireRole(model.RoleAdmin)
	mux := srv.Mux()
	mux.Handle("GET /api/settings/system", httpapi.RequireAuth(http.HandlerFunc(s.handleGet)))
	mux.Handle("PUT /api/settings/system", admin(http.HandlerFunc(s.handlePut(srv))))
	mux.Handle("POST /api/settings/system/proxy/ack", admin(http.HandlerFunc(s.handleAck(srv))))
	mux.Handle("POST /api/settings/system/podman/restart", admin(http.HandlerFunc(s.handleRestartPodman(srv))))
	return nil
}

func (s *Service) handleGet(w http.ResponseWriter, _ *http.Request) {
	view, err := s.Get()
	if err != nil {
		httpapi.WriteError(w, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (s *Service) handlePut(srv *httpapi.Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var update Update
		if err := httpapi.DecodeJSON(r, &update); err != nil {
			srv.AuditResult(r, "settings.system.update", "系统设置", "更新系统设置失败", "failure")
			httpapi.WriteError(w, err)
			return
		}
		saved, err := s.Save(update)
		if err != nil {
			srv.AuditResult(r, "settings.system.update", "系统设置", "更新系统设置失败", "failure")
			httpapi.WriteError(w, err)
			return
		}
		srv.Audit(r, "settings.system.update", "系统设置", auditDetail(saved))
		httpapi.WriteJSON(w, http.StatusOK, saved)
	}
}

func (s *Service) handleAck(srv *httpapi.Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		saved, err := s.AckRestart()
		if err != nil {
			srv.AuditResult(r, "settings.system.restart_ack", "系统设置", "确认 Podman 重启失败", "failure")
			httpapi.WriteError(w, err)
			return
		}
		srv.Audit(r, "settings.system.restart_ack", "系统设置", "管理员确认已重启 Podman 服务")
		httpapi.WriteJSON(w, http.StatusOK, saved)
	}
}

func (s *Service) handleRestartPodman(srv *httpapi.Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if srv.Config.Mode != "demo" {
			socket := strings.TrimSpace(srv.Config.BackupSocket)
			if socket == "" {
				srv.AuditResult(r, "settings.podman.restart", "vantage-podman.service", "守卫服务未连接，无法远程重启", "failure")
				httpapi.WriteError(w, model.NewAppError(http.StatusServiceUnavailable, "GUARDD_UNAVAILABLE", "当前环境未连接守卫服务，请在终端手动执行 systemctl restart vantage-podman.service。"))
				return
			}
			if err := requestGuarddPodmanRestart(r.Context(), socket); err != nil {
				srv.AuditResult(r, "settings.podman.restart", "vantage-podman.service", err.Error(), "failure")
				httpapi.WriteError(w, model.NewAppError(http.StatusBadGateway, "RESTART_FAILED", "重启 Podman 服务失败："+err.Error()))
				return
			}
		}
		saved, err := s.AckRestart()
		if err != nil {
			httpapi.WriteError(w, err)
			return
		}
		srv.Audit(r, "settings.podman.restart", "vantage-podman.service", "通过守卫服务重启 vantage-podman.service 成功")
		httpapi.WriteJSON(w, http.StatusOK, saved)
	}
}

func requestGuarddPodmanRestart(ctx context.Context, socket string) error {
	callCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(callCtx, "unix", socket)
	if err != nil {
		return fmt.Errorf("连接守卫服务失败：%w", err)
	}
	defer conn.Close()
	if dl, ok := callCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	wire, err := json.Marshal(ipc.Request{Op: "restart-podman"})
	if err != nil {
		return err
	}
	if _, err := conn.Write(append(wire, '\n')); err != nil {
		return fmt.Errorf("发送重启指令失败：%w", err)
	}
	line, err := bufio.NewReader(io.LimitReader(conn, ipc.MaxLineBytes)).ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("读取守卫响应失败：%w", err)
	}
	var resp ipc.Response
	if err := json.Unmarshal(line, &resp); err != nil {
		return fmt.Errorf("解析守卫响应失败：%w", err)
	}
	if !resp.OK {
		if resp.Error != "" {
			return errors.New(resp.Error)
		}
		return errors.New("守卫服务拒绝重启请求")
	}
	return nil
}

// auditDetail is safe for the audit log: it records modes and presence flags only,
// never proxy URLs, usernames, passwords or ciphertext.
func auditDetail(view SystemSettings) string {
	mode := "Docker 官方"
	switch view.Registry.Mode {
	case RegistryMirror:
		mode = "国内镜像"
	case RegistryCustom:
		mode = "自定义源"
	}
	proxy := "未启用"
	if view.Proxy.HTTPProxy != "" || view.Proxy.HTTPSProxy != "" {
		proxy = "已启用"
	}
	credentials := "未配置"
	if view.Proxy.PasswordConfigured {
		credentials = "已配置"
	}
	restart := "无需重启"
	if view.RestartRequired {
		restart = "待确认 Podman 重启"
	}
	return fmt.Sprintf("镜像源=%s；代理=%s；代理凭据=%s；%s", mode, proxy, credentials, restart)
}
