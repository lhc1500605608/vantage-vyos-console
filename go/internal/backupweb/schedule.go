package backupweb

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"vantage/internal/backup"
	"vantage/internal/httpapi"
	"vantage/internal/model"
)

const kvBackupScheduleKey = "backup.schedule"

// BackupSchedule persists the automated local + WebDAV backup cadence.
type BackupSchedule struct {
	Enabled       bool   `json:"enabled"`
	IntervalHours int    `json:"intervalHours"`
	LastRunAt     *int64 `json:"lastRunAt,omitempty"`
	LastStatus    string `json:"lastStatus,omitempty"`
	LastDetail    string `json:"lastDetail,omitempty"`
	NextRunAt     *int64 `json:"nextRunAt,omitempty"`
}

type backupScheduleInput struct {
	Enabled       bool `json:"enabled"`
	IntervalHours int  `json:"intervalHours"`
}

func validScheduleInterval(hours int) bool {
	switch hours {
	case 6, 12, 24, 72, 168:
		return true
	}
	return false
}

func defaultBackupSchedule() BackupSchedule {
	return BackupSchedule{
		Enabled:       false,
		IntervalHours: 24,
	}
}

func (m *Module) loadSchedule() BackupSchedule {
	if m == nil || m.db == nil {
		return defaultBackupSchedule()
	}
	var raw string
	if err := m.db.QueryRow(`SELECT value FROM kv WHERE key = ?`, kvBackupScheduleKey).Scan(&raw); err != nil {
		return defaultBackupSchedule()
	}
	var cfg BackupSchedule
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return defaultBackupSchedule()
	}
	if !validScheduleInterval(cfg.IntervalHours) {
		cfg.IntervalHours = 24
	}
	return cfg
}

func (m *Module) saveSchedule(cfg BackupSchedule) error {
	if m == nil || m.db == nil {
		return model.NewAppError(503, "BACKUP_SCHEDULE_UNAVAILABLE", "当前实例未挂载数据库，无法保存定时备份策略。")
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	_, err = m.db.Exec(
		`INSERT INTO kv(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		kvBackupScheduleKey, string(raw),
	)
	return err
}

func (m *Module) handleScheduleGet() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		m.schedMu.Lock()
		cfg := m.loadSchedule()
		m.schedMu.Unlock()
		httpapi.WriteJSON(w, http.StatusOK, cfg)
	}
}

func (m *Module) handleSchedulePut(srv *httpapi.Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var input backupScheduleInput
		if err := httpapi.DecodeJSON(r, &input); err != nil {
			httpapi.WriteError(w, err)
			return
		}
		if !validScheduleInterval(input.IntervalHours) {
			httpapi.WriteError(w, model.NewAppError(400, "VALIDATION_ERROR", "备份周期仅支持 6、12、24、72 或 168 小时。"))
			return
		}
		m.schedMu.Lock()
		cfg := m.loadSchedule()
		cfg.Enabled = input.Enabled
		cfg.IntervalHours = input.IntervalHours
		nowMs := time.Now().UnixMilli()
		if cfg.Enabled {
			next := nowMs + int64(cfg.IntervalHours)*3600*1000
			cfg.NextRunAt = &next
		} else {
			cfg.NextRunAt = nil
		}
		err := m.saveSchedule(cfg)
		m.schedMu.Unlock()
		if err != nil {
			httpapi.WriteError(w, err)
			return
		}
		detail := "已关闭定时自动备份"
		if cfg.Enabled {
			detail = fmt.Sprintf("已开启定时自动备份（每 %d 小时自动归档并按 WebDAV 配置上传）", cfg.IntervalHours)
		}
		srv.AuditResult(r, "backups.schedule.updated", "定时备份", detail, "success")
		httpapi.WriteJSON(w, http.StatusOK, cfg)
	}
}

// startScheduler runs a low-overhead 60s ticker that triggers scheduled backups
// when enabled and due. Stops cleanly when m.ctx is cancelled.
func (m *Module) startScheduler() {
	if m == nil || m.db == nil || m.client == nil {
		return
	}
	m.schedOnce.Do(func() {
		go func() {
			ticker := time.NewTicker(60 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-m.ctx.Done():
					return
				case <-ticker.C:
					m.tickSchedule()
				}
			}
		}()
	})
}

func (m *Module) tickSchedule() {
	m.schedMu.Lock()
	cfg := m.loadSchedule()
	nowMs := time.Now().UnixMilli()
	if !cfg.Enabled || cfg.NextRunAt == nil || nowMs < *cfg.NextRunAt {
		m.schedMu.Unlock()
		return
	}
	// Advance nextRunAt before releasing lock to avoid duplicate firing.
	next := nowMs + int64(cfg.IntervalHours)*3600*1000
	cfg.NextRunAt = &next
	_ = m.saveSchedule(cfg)
	m.schedMu.Unlock()

	ctx, cancel := context.WithTimeout(m.ctx, 180*time.Second)
	defer cancel()

	var target *backup.WebDAVConfig
	if m.webdav != nil {
		if resolved, _, err := m.webdav.Target(); err == nil {
			target = resolved
		}
	}
	summary, cerr := m.client.Run(ctx, target)
	ranAt := time.Now().UnixMilli()

	m.schedMu.Lock()
	latest := m.loadSchedule()
	latest.LastRunAt = &ranAt
	if cerr != nil {
		latest.LastStatus = "failed"
		latest.LastDetail = fmt.Sprintf("定时备份失败（%s）", auditCode(cerr.Code))
	} else if summary.UploadStatus == "failed" {
		latest.LastStatus = "upload_failed"
		latest.LastDetail = fmt.Sprintf("本地归档 %s 已创建，WebDAV 上传失败（%s）", summary.Name, auditCode(summary.UploadCode))
	} else if summary.UploadStatus == "ok" {
		latest.LastStatus = "ok"
		latest.LastDetail = fmt.Sprintf("已创建归档 %s 并上传至 WebDAV", summary.Name)
	} else {
		latest.LastStatus = "ok"
		latest.LastDetail = fmt.Sprintf("已创建本地归档 %s", summary.Name)
	}
	_ = m.saveSchedule(latest)
	m.schedMu.Unlock()
}

// Keep unused imports clean if needed.
var _ = (*sql.DB)(nil)
var _ = (*sync.Mutex)(nil)
