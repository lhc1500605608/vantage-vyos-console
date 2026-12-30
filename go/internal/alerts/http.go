package alerts

import (
	"errors"
	"log"
	"net/http"

	"vantage/internal/httpapi"
	"vantage/internal/model"
)

// RegisterRoutes mounts the admin alert endpoints on the shared mux. RBAC uses
// the existing httpapi helpers; CSRF/origin checks are enforced globally by
// httpapi.Server.ServeHTTP for all non-GET /api requests.
func RegisterRoutes(srv *httpapi.Server, svc *Service) error {
	if srv == nil {
		return errors.New("alerts: nil httpapi server")
	}
	if svc == nil {
		return errors.New("alerts: nil service")
	}
	admin := httpapi.RequireRole(model.RoleAdmin)
	mux := srv.Mux()
	mux.Handle("GET /api/alerts/status", admin(svc.statusHandler()))
	mux.Handle("POST /api/alerts/test", admin(svc.testHandler(srv)))
	mux.Handle("POST /api/alerts/check", admin(svc.checkHandler(srv)))
	mux.Handle("GET /api/alerts/channels", admin(svc.listChannelsHandler()))
	mux.Handle("POST /api/alerts/channels", admin(svc.createChannelHandler(srv)))
	mux.Handle("PUT /api/alerts/channels/{id}", admin(svc.updateChannelHandler(srv)))
	mux.Handle("PATCH /api/alerts/channels/{id}", admin(svc.updateChannelHandler(srv)))
	mux.Handle("DELETE /api/alerts/channels/{id}", admin(svc.deleteChannelHandler(srv)))
	mux.Handle("POST /api/alerts/channels/{id}/test", admin(svc.testChannelHandler(srv)))
	return nil
}

func (s *Service) statusHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		status, err := s.Status(r.Context())
		if err != nil {
			log.Printf("alerts: status query failed: %v", err)
			httpapi.WriteError(w, model.NewAppError(500, "ALERTS_STATUS_FAILED", "读取告警状态失败。"))
			return
		}
		httpapi.WriteJSON(w, http.StatusOK, status)
	}
}

func (s *Service) testHandler(srv *httpapi.Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		result, err := s.SendTest(r.Context())
		if err != nil {
			if errors.Is(err, ErrNotConfigured) {
				httpapi.WriteError(w, model.NewAppError(503, "ALERTS_NOT_CONFIGURED", "未配置可用的外发告警 Webhook 通道，无法发送测试告警。请配置并启用通道，或设置 ALERT_WEBHOOK_URL。"))
				return
			}
			log.Printf("alerts: test delivery failed internally: %v", err)
			httpapi.WriteError(w, model.NewAppError(500, "ALERTS_TEST_FAILED", "测试告警投递内部错误。"))
			return
		}
		outcome := "success"
		detail := "测试告警已投递"
		if !result.Delivered {
			outcome = "failure"
			detail = "测试告警未投递（状态 " + result.Status + "）"
		}
		srv.AuditResult(r, "alerts.test", "外发告警 Webhook", detail, outcome)
		httpapi.WriteJSON(w, http.StatusOK, result)
	}
}

func (s *Service) checkHandler(srv *httpapi.Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		status, err := s.CheckNow(r.Context())
		if err != nil {
			log.Printf("alerts: immediate check failed: %v", err)
			srv.AuditResult(r, "alerts.check", "外发告警采样", "立即采样失败", "failure")
			httpapi.WriteError(w, model.NewAppError(500, "ALERTS_CHECK_FAILED", "立即采样主机健康与变更信号失败。"))
			return
		}
		srv.Audit(r, "alerts.check", "外发告警采样", "立即采样主机健康与变更信号")
		httpapi.WriteJSON(w, http.StatusOK, status)
	}
}

// writeChannelError maps service validation/permission errors to the standard
// error envelope and turns unexpected errors into a generic 500. Unexpected
// errors are logged without request input, so URLs and secrets never reach logs.
func writeChannelError(w http.ResponseWriter, err error, code, message string) {
	var appErr *model.AppError
	if errors.As(err, &appErr) {
		httpapi.WriteError(w, appErr)
		return
	}
	log.Printf("alerts: channel operation failed: %v", err)
	httpapi.WriteError(w, model.NewAppError(500, code, message))
}

func channelAuditDetail(view ChannelConfigView) string {
	state := "已停用"
	if view.Enabled {
		state = "已启用"
	}
	return view.Name + "（" + view.URL + "，" + state + "）"
}

func (s *Service) listChannelsHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		list, err := s.ListChannels(r.Context())
		if err != nil {
			writeChannelError(w, err, "ALERTS_CHANNELS_FAILED", "读取 Webhook 通道失败。")
			return
		}
		httpapi.WriteJSON(w, http.StatusOK, list)
	}
}

func (s *Service) createChannelHandler(srv *httpapi.Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var input ChannelCreateInput
		if err := httpapi.DecodeJSON(r, &input); err != nil {
			httpapi.WriteError(w, err)
			return
		}
		view, err := s.CreateChannel(r.Context(), input)
		if err != nil {
			writeChannelError(w, err, "ALERTS_CHANNEL_CREATE_FAILED", "保存 Webhook 通道失败。")
			return
		}
		srv.Audit(r, "alerts.channel.create", "Webhook 通道", "新建通道 "+channelAuditDetail(*view))
		httpapi.WriteJSON(w, http.StatusCreated, view)
	}
}

func (s *Service) updateChannelHandler(srv *httpapi.Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var input ChannelUpdateInput
		if err := httpapi.DecodeJSON(r, &input); err != nil {
			httpapi.WriteError(w, err)
			return
		}
		view, err := s.UpdateChannel(r.Context(), r.PathValue("id"), input)
		if err != nil {
			writeChannelError(w, err, "ALERTS_CHANNEL_UPDATE_FAILED", "更新 Webhook 通道失败。")
			return
		}
		srv.Audit(r, "alerts.channel.update", "Webhook 通道", "更新通道 "+channelAuditDetail(*view))
		httpapi.WriteJSON(w, http.StatusOK, view)
	}
}

func (s *Service) deleteChannelHandler(srv *httpapi.Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if err := s.DeleteChannel(r.Context(), id); err != nil {
			writeChannelError(w, err, "ALERTS_CHANNEL_DELETE_FAILED", "删除 Webhook 通道失败。")
			return
		}
		srv.Audit(r, "alerts.channel.delete", "Webhook 通道", "删除通道 "+id)
		httpapi.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
	}
}

func (s *Service) testChannelHandler(srv *httpapi.Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		result, err := s.SendTestChannel(r.Context(), r.PathValue("id"))
		if err != nil {
			if errors.Is(err, ErrNotConfigured) {
				srv.AuditResult(r, "alerts.channel.test", "Webhook 通道", "环境变量通道未配置，无法发送测试告警", "failure")
				httpapi.WriteError(w, model.NewAppError(503, "ALERTS_NOT_CONFIGURED", "未配置环境变量通道（ALERT_WEBHOOK_URL），无法发送测试告警。"))
				return
			}
			var appErr *model.AppError
			if errors.As(err, &appErr) {
				if appErr.Code == "ALERTS_CHANNEL_NOT_FOUND" {
					srv.AuditResult(r, "alerts.channel.test", "Webhook 通道", "测试通道不存在", "failure")
				}
				httpapi.WriteError(w, appErr)
				return
			}
			log.Printf("alerts: channel test failed internally: %v", err)
			httpapi.WriteError(w, model.NewAppError(500, "ALERTS_TEST_FAILED", "测试告警投递内部错误。"))
			return
		}
		outcome := "success"
		detail := "测试通道已投递"
		if !result.Delivered {
			outcome = "failure"
			detail = "测试通道未投递（状态 " + result.Status + "）"
		}
		target := "Webhook 通道"
		if len(result.Channels) > 0 && result.Channels[0].ChannelName != "" {
			target = "Webhook 通道 " + result.Channels[0].ChannelName
		}
		srv.AuditResult(r, "alerts.channel.test", target, detail, outcome)
		httpapi.WriteJSON(w, http.StatusOK, result)
	}
}
