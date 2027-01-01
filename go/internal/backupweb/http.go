package backupweb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"vantage/internal/auth"
	"vantage/internal/backup"
	"vantage/internal/backupconfig"
	"vantage/internal/httpapi"
	"vantage/internal/model"
)

const (
	webDAVCodeEncryptionUnavailable  = "WEBDAV_ENCRYPTION_UNAVAILABLE"
	webDAVCodeCredentialsUnavailable = "WEBDAV_CREDENTIALS_UNAVAILABLE"
	webDAVCodeConfigUnavailable      = "WEBDAV_CONFIG_UNAVAILABLE"
)

// StatusResponse is the JSON body of GET /api/backups/status. It embeds the
// safe guardd status and adds reachability flags for the API layer.
type StatusResponse struct {
	Reachable bool `json:"reachable"`
	Supported bool `json:"supported"`
	Available bool `json:"available"`
	backup.Status
}

// Module wires the admin-only backup endpoints to the guardd backup client.
type Module struct {
	client    *Client
	ctx       context.Context
	cancel    context.CancelFunc
	webdav    *backupconfig.Service
	db        *sql.DB
	schedMu   sync.Mutex
	schedOnce sync.Once
}

// NewModule builds a backup module bound to guardd's API socket. An empty
// socket leaves the routes registered but reports backups as unavailable.
// Without a configuration store the WebDAV admin endpoints report unavailable
// and runs keep guardd's environment-configured destination.
func NewModule(socket string) *Module {
	ctx, cancel := context.WithCancel(context.Background())
	return &Module{client: NewClient(socket), ctx: ctx, cancel: cancel}
}

// NewModuleWithConfig builds a backup module with the encrypted WebDAV
// configuration store. An absent VANTAGE_DATA_KEY leaves encryption
// unavailable (the routes still report it); an invalid key fails startup.
func NewModuleWithConfig(socket string, db *sql.DB, rawDataKey string) (*Module, error) {
	key, err := auth.ParseDataKey(rawDataKey)
	if err != nil {
		return nil, err
	}
	configSvc, err := backupconfig.New(db, key)
	if err != nil {
		return nil, err
	}
	module := NewModule(socket)
	module.webdav = configSvc
	module.db = db
	module.startScheduler()
	return module, nil
}

// Client exposes the configured IPC client (used by tests).
func (m *Module) Client() *Client { return m.client }

// Close cancels in-flight guardd calls; safe to call more than once.
func (m *Module) Close() {
	if m == nil {
		return
	}
	if m.cancel != nil {
		m.cancel()
	}
}

// Register mounts the endpoints on the shared mux. RBAC uses
// httpapi.RequireRole(admin); CSRF and JSON content-type checks are enforced
// globally by httpapi.Server.ServeHTTP for non-GET /api requests. Restore is
// intentionally not registered: it remains CLI-only.
func (m *Module) Register(srv *httpapi.Server) error {
	if srv == nil {
		return errors.New("backupweb: nil httpapi server")
	}
	if m == nil || m.client == nil {
		return errors.New("backupweb: nil module")
	}
	if m.ctx == nil {
		m.ctx, m.cancel = context.WithCancel(context.Background())
	}
	admin := httpapi.RequireRole(model.RoleAdmin)
	mux := srv.Mux()
	mux.Handle("GET /api/backups/status", admin(m.handleStatus()))
	mux.Handle("POST /api/backups/run", admin(m.handleRun(srv)))
	mux.Handle("POST /api/backups/verify", admin(m.handleVerify(srv)))
	mux.Handle("GET /api/backups/download/{name}", admin(m.handleDownload(srv)))
	mux.Handle("GET /api/backups/webdav", admin(m.handleWebDAVGet()))
	mux.Handle("PUT /api/backups/webdav", admin(m.handleWebDAVPut(srv)))
	mux.Handle("DELETE /api/backups/webdav", admin(m.handleWebDAVDelete(srv)))
	mux.Handle("POST /api/backups/webdav/probe-cert", admin(m.handleWebDAVProbeCert(srv)))
	mux.Handle("GET /api/backups/schedule", admin(m.handleScheduleGet()))
	mux.Handle("PUT /api/backups/schedule", admin(m.handleSchedulePut(srv)))
	return nil
}

func (m *Module) requestContext(r *http.Request) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(r.Context())
	stop := context.AfterFunc(m.ctx, cancel)
	return ctx, func() { stop(); cancel() }
}

func unavailableStatus(code, notice string) StatusResponse {
	return StatusResponse{
		Status: backup.Status{
			Configured:    false,
			Code:          code,
			Notice:        notice,
			Entries:       []backup.ManifestEntryView{},
			RestorePolicy: "cli-only",
			Limits: backup.LimitsView{
				MaxDownloadBytes:   int64(backup.MaxManagedBackupBytes),
				DownloadChunkBytes: backup.MaxDownloadChunkBytes,
			},
		},
	}
}

func (m *Module) handleStatus() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := m.requestContext(r)
		defer cancel()
		status, cerr := m.client.Status(ctx)
		if cerr != nil {
			switch {
			case cerr.Transport:
				notice := "无法连接 guardd 备份服务，请检查 guardd 是否运行以及 VANTAGE_GUARD_SOCKET 配置。"
				resp := unavailableStatus("GUARD_UNREACHABLE", notice)
				if cerr.Code == "BACKUP_UNAVAILABLE" {
					resp.Notice = "未配置或已禁用 VANTAGE_GUARD_SOCKET，Web 加密备份不可用。"
				}
				httpapi.WriteJSON(w, http.StatusOK, resp)
				return
			case cerr.Code == "FORBIDDEN" || cerr.Code == "UNKNOWN_OP" || cerr.Code == "UNSUPPORTED":
				resp := unavailableStatus("UNSUPPORTED", "当前 guardd 不支持或拒绝 Web 加密备份操作，请升级 guardd 或检查 API socket 授权。")
				resp.Reachable = true
				httpapi.WriteJSON(w, http.StatusOK, resp)
				return
			default:
				httpapi.WriteError(w, httpErrorFor(cerr))
				return
			}
		}
		resp := StatusResponse{Reachable: true, Supported: true, Available: status.Configured}
		resp.Status = *status
		m.overlayWebDAVStatus(&resp)
		httpapi.WriteJSON(w, http.StatusOK, resp)
	}
}

func (m *Module) overlayWebDAVStatus(resp *StatusResponse) {
	if m == nil || m.webdav == nil || resp == nil {
		return
	}
	target, _, err := m.webdav.Target()
	if err != nil {
		code, notice := webDAVCodeConfigUnavailable, "WebDAV 配置读取失败，本地备份不受影响。"
		switch {
		case errors.Is(err, backupconfig.ErrEncryptionUnavailable):
			code, notice = webDAVCodeEncryptionUnavailable, "未配置 VANTAGE_DATA_KEY，无法读取 WebDAV 配置。"
		case errors.Is(err, backupconfig.ErrCredentialsUnavailable):
			code, notice = webDAVCodeCredentialsUnavailable, "WebDAV 凭据无法解密，请检查 VANTAGE_DATA_KEY 或重新保存配置。"
		}
		resp.WebDAV = backup.WebDAVStatus{Configured: true, Code: code, Notice: notice}
		return
	}
	if target == nil {
		return
	}
	redacted := target.Target()
	resp.WebDAV = backup.WebDAVStatus{
		Configured: true,
		Target:     redacted,
		Code:       backup.WebDAVCodeReady,
		Notice:     "已启用，每次成功归档后上传。",
	}
	if resp.LastUpload != nil {
		last := *resp.LastUpload
		last.Target = redacted
		resp.LastUpload = &last
	}
}

func (m *Module) handleRun(srv *httpapi.Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := m.requestContext(r)
		defer cancel()
		var target *backup.WebDAVConfig
		if m.webdav != nil {
			resolved, _, err := m.webdav.Target()
			if err != nil {
				appErr := backupconfig.ErrorFor(err)
				srv.AuditResult(r, "backups.run", "加密备份", "立即创建加密备份失败（"+auditCode(appErr.Code)+"）", "failure")
				httpapi.WriteError(w, appErr)
				return
			}
			target = resolved
		}
		summary, cerr := m.client.Run(ctx, target)
		if cerr != nil {
			srv.AuditResult(r, "backups.run", "加密备份", "立即创建加密备份失败（"+auditCode(cerr.Code)+"）", "failure")
			httpapi.WriteError(w, httpErrorFor(cerr))
			return
		}
		detail := fmt.Sprintf("已创建加密备份归档 %s（%d 字节，%s），保留 %d 份，清理 %d 份，跳过 %d 份", summary.Name, summary.Size, summary.Container, summary.Kept, summary.Pruned, summary.Skipped)
		result := "success"
		if summary.UploadStatus == "failed" {
			result = "failure"
			detail += fmt.Sprintf("；WebDAV 上传失败（%s），本地归档已保留", auditCode(summary.UploadCode))
		} else if summary.UploadStatus == "ok" {
			detail += "；WebDAV 上传成功"
		}
		srv.AuditResult(r, "backups.run", "加密备份", detail, result)
		httpapi.WriteJSON(w, http.StatusOK, summary)
	}
}

func (m *Module) handleVerify(srv *httpapi.Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := m.requestContext(r)
		defer cancel()
		summary, cerr := m.client.Verify(ctx)
		if cerr != nil {
			srv.AuditResult(r, "backups.verify", "加密备份", "校验加密备份失败（"+auditCode(cerr.Code)+"）", "failure")
			httpapi.WriteError(w, httpErrorFor(cerr))
			return
		}
		result := "success"
		if !summary.OK {
			result = "failure"
		}
		srv.AuditResult(r, "backups.verify", "加密备份", fmt.Sprintf("校验加密备份：共 %d 份，通过 %d 份，失败 %d 份", summary.Total, summary.Passed, summary.Failed), result)
		httpapi.WriteJSON(w, http.StatusOK, summary)
	}
}

func (m *Module) handleDownload(srv *httpapi.Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if !backup.IsManagedBackupName(name) || filepath.Base(name) != name || strings.ContainsAny(name, `/\`) {
			srv.AuditResult(r, "backups.download", "加密备份", "下载加密备份被拒绝：备份文件名无效", "failure")
			httpapi.WriteError(w, model.NewAppError(400, "BACKUP_INVALID_NAME", "备份文件名无效。"))
			return
		}
		ctx, cancel := m.requestContext(r)
		defer cancel()
		data, cerr := m.client.Download(ctx, name)
		if cerr != nil {
			srv.AuditResult(r, "backups.download", name, "下载加密备份失败（"+auditCode(cerr.Code)+"）", "failure")
			httpapi.WriteError(w, httpErrorFor(cerr))
			return
		}
		header := w.Header()
		contentType := "application/octet-stream"
		if backup.IsArchiveManagedName(name) {
			contentType = "application/gzip"
		}
		header.Set("Content-Type", contentType)
		header.Set("Content-Disposition", `attachment; filename="`+name+`"`)
		header.Set("Content-Length", strconv.Itoa(len(data)))
		header.Set("Cache-Control", "no-store")
		header.Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write(data); err != nil {
			srv.AuditResult(r, "backups.download", name, "下载加密备份中断", "failure")
			return
		}
		srv.AuditResult(r, "backups.download", name, fmt.Sprintf("已下载加密备份密文 %s（%d 字节）", name, len(data)), "success")
	}
}

func webDAVConfigUnavailable() *model.AppError {
	return model.NewAppError(http.StatusServiceUnavailable, "WEBDAV_CONFIG_UNAVAILABLE", "WebDAV 配置存储不可用。")
}

func (m *Module) handleWebDAVGet() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if m.webdav == nil {
			httpapi.WriteJSON(w, http.StatusOK, backupconfig.View{})
			return
		}
		view, err := m.webdav.Get()
		if err != nil {
			httpapi.WriteError(w, backupconfig.ErrorFor(err))
			return
		}
		httpapi.WriteJSON(w, http.StatusOK, view)
	}
}

func (m *Module) handleWebDAVPut(srv *httpapi.Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in backupconfig.Input
		if err := httpapi.DecodeJSON(r, &in); err != nil {
			srv.AuditResult(r, "backups.webdav.update", "WebDAV 上传配置", "保存 WebDAV 配置失败（INVALID_REQUEST）", "failure")
			httpapi.WriteError(w, err)
			return
		}
		if m.webdav == nil {
			srv.AuditResult(r, "backups.webdav.update", "WebDAV 上传配置", "保存 WebDAV 配置失败（WEBDAV_CONFIG_UNAVAILABLE）", "failure")
			httpapi.WriteError(w, webDAVConfigUnavailable())
			return
		}
		view, err := m.webdav.Save(in)
		if err != nil {
			appErr := backupconfig.ErrorFor(err)
			srv.AuditResult(r, "backups.webdav.update", "WebDAV 上传配置", "保存 WebDAV 配置失败（"+auditCode(appErr.Code)+"）", "failure")
			httpapi.WriteError(w, appErr)
			return
		}
		detail := "已保存 WebDAV 上传配置（已停用）"
		if view.Enabled {
			detail = "已保存 WebDAV 上传配置（已启用）"
		}
		srv.AuditResult(r, "backups.webdav.update", "WebDAV 上传配置", detail, "success")
		httpapi.WriteJSON(w, http.StatusOK, view)
	}
}

func (m *Module) handleWebDAVDelete(srv *httpapi.Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if m.webdav == nil {
			srv.AuditResult(r, "backups.webdav.delete", "WebDAV 上传配置", "移除 WebDAV 配置失败（WEBDAV_CONFIG_UNAVAILABLE）", "failure")
			httpapi.WriteError(w, webDAVConfigUnavailable())
			return
		}
		if err := m.webdav.Delete(); err != nil {
			appErr := backupconfig.ErrorFor(err)
			srv.AuditResult(r, "backups.webdav.delete", "WebDAV 上传配置", "移除 WebDAV 配置失败（"+auditCode(appErr.Code)+"）", "failure")
			httpapi.WriteError(w, appErr)
			return
		}
		view, err := m.webdav.Get()
		if err != nil {
			httpapi.WriteError(w, backupconfig.ErrorFor(err))
			return
		}
		srv.AuditResult(r, "backups.webdav.delete", "WebDAV 上传配置", "已移除 WebDAV 上传配置", "success")
		httpapi.WriteJSON(w, http.StatusOK, view)
	}
}

type webDAVProbeRequest struct {
	URL string `json:"url"`
}

func webDAVProbeErrorFor(err error) *model.AppError {
	var werr *backup.WebDAVError
	if errors.As(err, &werr) {
		switch werr.Code {
		case backup.WebDAVCodeInvalidURL:
			return model.NewAppError(http.StatusBadRequest, "WEBDAV_INVALID_CONFIG", "WebDAV 地址无效：不能包含账号、查询参数、片段或 . / .. 路径段。")
		case backup.WebDAVCodeInsecureURL:
			return model.NewAppError(http.StatusBadRequest, "WEBDAV_INVALID_CONFIG", "WebDAV 地址必须使用 HTTPS（仅回环地址允许 HTTP）。")
		case backup.WebDAVProbeCodeTimeout:
			return model.NewAppError(http.StatusGatewayTimeout, "WEBDAV_PROBE_TIMEOUT", "读取 WebDAV 证书超时，请检查地址和端口。")
		case backup.WebDAVProbeCodeTLS:
			return model.NewAppError(http.StatusBadGateway, "WEBDAV_PROBE_TLS", "TLS 握手失败，请检查地址、端口和证书。")
		case backup.WebDAVProbeCodeNetwork:
			return model.NewAppError(http.StatusBadGateway, "WEBDAV_PROBE_UNREACHABLE", "无法连接 WebDAV 地址。")
		}
	}
	return model.NewAppError(http.StatusBadGateway, "WEBDAV_PROBE_FAILED", "无法读取 WebDAV 证书。")
}

func (m *Module) handleWebDAVProbeCert(srv *httpapi.Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in webDAVProbeRequest
		if err := httpapi.DecodeJSON(r, &in); err != nil {
			srv.AuditResult(r, "backups.webdav.probe", "WebDAV 证书", "读取 WebDAV 证书失败（INVALID_REQUEST）", "failure")
			httpapi.WriteError(w, err)
			return
		}
		rawURL := strings.TrimSpace(in.URL)
		if rawURL == "" {
			if m.webdav == nil {
				srv.AuditResult(r, "backups.webdav.probe", "WebDAV 证书", "读取 WebDAV 证书失败（WEBDAV_CONFIG_UNAVAILABLE）", "failure")
				httpapi.WriteError(w, webDAVConfigUnavailable())
				return
			}
			stored, err := m.webdav.StoredURL()
			if err != nil {
				appErr := backupconfig.ErrorFor(err)
				srv.AuditResult(r, "backups.webdav.probe", "WebDAV 证书", "读取 WebDAV 证书失败（"+auditCode(appErr.Code)+"）", "failure")
				httpapi.WriteError(w, appErr)
				return
			}
			rawURL = stored
		}
		cert, err := backup.ProbeWebDAVCertificate(r.Context(), rawURL)
		if err != nil {
			appErr := webDAVProbeErrorFor(err)
			srv.AuditResult(r, "backups.webdav.probe", "WebDAV 证书", "读取 WebDAV 证书失败（"+auditCode(appErr.Code)+"）", "failure")
			httpapi.WriteError(w, appErr)
			return
		}
		srv.Audit(r, "backups.webdav.probe", "WebDAV 证书", "已读取 WebDAV 叶子证书指纹")
		httpapi.WriteJSON(w, http.StatusOK, cert)
	}
}

// httpErrorFor maps backup IPC failures to safe HTTP errors. Raw guardd error
// text, filesystem paths and crypto details are never forwarded.
func httpErrorFor(cerr *CallError) *model.AppError {
	code := ""
	if cerr != nil {
		code = cerr.Code
	}
	switch code {
	case "BACKUP_DISABLED":
		return model.NewAppError(503, "BACKUP_DISABLED", "Web 加密备份未启用：guardd 未配置备份口令、口令强度不足或备份目录不可用。")
	case "BACKUP_BUSY":
		return model.NewAppError(409, "BACKUP_BUSY", "已有备份任务正在运行，请稍后再试。")
	case "INVALID_NAME", "INVALID_REQUEST":
		return model.NewAppError(400, "BACKUP_INVALID_REQUEST", "备份请求无效。")
	case "NOT_FOUND":
		return model.NewAppError(404, "BACKUP_NOT_FOUND", "未找到受管的加密备份。")
	case "UNSAFE_FILE":
		return model.NewAppError(409, "BACKUP_FILE_UNSAFE", "备份文件未通过安全检查，已拒绝读取。")
	case "TOO_MANY":
		return model.NewAppError(422, "BACKUP_TOO_MANY", "受管备份数量超过单次校验上限，请使用 CLI 校验。")
	case "BACKUP_TIMEOUT":
		return model.NewAppError(504, "BACKUP_TIMEOUT", "备份操作超时，请稍后在状态中确认结果。")
	case "BACKUP_CANCELED":
		return model.NewAppError(503, "BACKUP_CANCELED", "备份操作已取消。")
	case "BACKUP_UNAVAILABLE", "GUARD_UNREACHABLE", "GUARD_IO", "GUARD_PROTOCOL", "UNSUPPORTED", "FORBIDDEN", "UNKNOWN_OP":
		return model.NewAppError(503, "BACKUP_UNAVAILABLE", "guardd 备份服务暂不可用。")
	case "INTEGRITY":
		return model.NewAppError(502, "BACKUP_DOWNLOAD_INTEGRITY", "下载的备份密文完整性校验失败，请重试。")
	case "BACKUP_FAILED":
		return model.NewAppError(502, "BACKUP_FAILED", "备份操作失败，请查看 guardd 状态。")
	default:
		return model.NewAppError(502, "BACKUP_FAILED", "备份操作失败。")
	}
}

// auditCode keeps only a bounded, safe token for audit details.
func auditCode(code string) string {
	var b strings.Builder
	for _, r := range code {
		if b.Len() >= 40 {
			break
		}
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "UNKNOWN"
	}
	return b.String()
}
