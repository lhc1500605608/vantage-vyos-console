package backupweb

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	"vantage/internal/backup"
	"vantage/internal/httpapi"
	"vantage/internal/model"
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
	client *Client
	ctx    context.Context
	cancel context.CancelFunc
}

// NewModule builds a backup module bound to guardd's API socket. An empty
// socket leaves the routes registered but reports backups as unavailable.
func NewModule(socket string) *Module {
	ctx, cancel := context.WithCancel(context.Background())
	return &Module{client: NewClient(socket), ctx: ctx, cancel: cancel}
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
		httpapi.WriteJSON(w, http.StatusOK, resp)
	}
}

func (m *Module) handleRun(srv *httpapi.Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := m.requestContext(r)
		defer cancel()
		summary, cerr := m.client.Run(ctx)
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
