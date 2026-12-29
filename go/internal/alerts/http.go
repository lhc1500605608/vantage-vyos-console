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
				httpapi.WriteError(w, model.NewAppError(503, "ALERTS_NOT_CONFIGURED", "未配置外发告警 Webhook（ALERT_WEBHOOK_URL），无法发送测试告警。"))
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
