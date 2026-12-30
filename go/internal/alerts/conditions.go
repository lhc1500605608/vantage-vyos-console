package alerts

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"time"

	"vantage/internal/hostfacts"
)

type conditionRow struct {
	Key          string
	Active       bool
	Severity     string
	Title        string
	Message      string
	Notified     bool
	ActiveSince  *int64
	LastNotified *int64
	LastEventID  *string
	UpdatedAt    int64
}

type conditionSpec struct {
	Key              string
	EventType        string
	Severity         string
	Title            string
	Message          string
	RecoveryTitle    string
	RecoveryMessage  string
	Active           *bool
	Metadata         map[string]any
	RecoveryMetadata map[string]any
}

func loadConditionRow(ctx context.Context, db *sql.DB, key string) (*conditionRow, error) {
	row := &conditionRow{}
	var active, notified int
	var activeSince, lastNotified sql.NullInt64
	var lastEvent sql.NullString
	err := db.QueryRowContext(ctx, `SELECT condition_key, active, severity, title, message, notified, active_since, last_notified_at, last_event_id
		FROM alerts_conditions WHERE condition_key = ?`, key).Scan(
		&row.Key, &active, &row.Severity, &row.Title, &row.Message, &notified, &activeSince, &lastNotified, &lastEvent)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	row.Active = active != 0
	row.Notified = notified != 0
	row.ActiveSince = nullInt64Ptr(activeSince)
	row.LastNotified = nullInt64Ptr(lastNotified)
	row.LastEventID = nullStringPtr(lastEvent)
	return row, nil
}

func saveConditionRow(ctx context.Context, db *sql.DB, row *conditionRow) error {
	active, notified := 0, 0
	if row.Active {
		active = 1
	}
	if row.Notified {
		notified = 1
	}
	_, err := db.ExecContext(ctx, `INSERT INTO alerts_conditions(
		condition_key, active, severity, title, message, notified, active_since, last_notified_at, last_event_id, updated_at
	) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(condition_key) DO UPDATE SET
		active = excluded.active, severity = excluded.severity, title = excluded.title, message = excluded.message,
		notified = excluded.notified, active_since = excluded.active_since, last_notified_at = excluded.last_notified_at,
		last_event_id = excluded.last_event_id, updated_at = excluded.updated_at`,
		row.Key, active, row.Severity, row.Title, row.Message, notified,
		nullableInt64Ptr(row.ActiveSince), nullableInt64Ptr(row.LastNotified), nullableStringPtr(row.LastEventID), row.UpdatedAt)
	return err
}

func nullableInt64Ptr(value *int64) any {
	if value == nil {
		return nil
	}
	return *value
}

func mergeMetadata(base, extra map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(extra))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func boolPtr(value bool) *bool { return &value }

func round2(value float64) float64 {
	return math.Round(value*100) / 100
}

// CheckNow samples host health and change/rollback signals, applies crossing,
// cooldown and recovery rules, persists any deliveries and returns the status.
func (s *Service) CheckNow(ctx context.Context) (*StatusView, error) {
	if s == nil {
		return nil, fmt.Errorf("alerts: nil service")
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	health := s.health(ctx)
	if err := s.checkHostConditionsLocked(ctx, health); err != nil {
		return nil, err
	}
	// Sample guardd before the DB signals so a fresh direct ROLLED_BACK /
	// RESCUE_HOLD observation can suppress duplicate rollback alerts from the
	// changes/audit fallback in the same pass. Read errors never fail the check.
	if err := s.checkGuardStatusLocked(ctx); err != nil {
		return nil, err
	}
	if err := s.checkChangeSignalsLocked(ctx); err != nil {
		return nil, err
	}
	s.lastCheckAt.Store(nowOrZero(s.now()))
	return s.Status(ctx)
}

func nowOrZero(now time.Time) int64 {
	if now.IsZero() {
		return time.Now().UnixMilli()
	}
	return now.UnixMilli()
}

func (s *Service) applyConditionLocked(ctx context.Context, spec conditionSpec, now time.Time) error {
	// A nil Active means the metric is unknown right now (for example a missing
	// sensor or unreadable procfs file): keep the previous state and never emit a
	// false recovery.
	if spec.Active == nil {
		return nil
	}
	existing, err := loadConditionRow(ctx, s.db, spec.Key)
	if err != nil {
		return err
	}
	nowMs := now.UnixMilli()

	if !*spec.Active {
		if existing == nil || !existing.Active {
			return nil
		}
		var recoveryEventID *string
		if existing.Notified && s.deliveryAvailable(ctx) {
			eventID := fmt.Sprintf("%s.recovered:%s:%d", spec.EventType, spec.Key, nowMs)
			metadata := mergeMetadata(map[string]any{"condition": spec.Key, "metric": spec.EventType, "state": "recovered"}, spec.RecoveryMetadata)
			event := s.buildEvent(now, eventID, spec.EventType+".recovered", SeverityInfo, spec.RecoveryTitle, spec.RecoveryMessage, metadata)
			inserted, err := s.enqueueLocked(ctx, event, true)
			if err != nil {
				return err
			}
			if inserted {
				id := eventID
				recoveryEventID = &id
			}
		}
		row := &conditionRow{
			Key: spec.Key, Active: false, Severity: spec.Severity, Title: spec.Title, Message: spec.Message,
			Notified: false, LastEventID: recoveryEventID, UpdatedAt: nowMs,
		}
		return saveConditionRow(ctx, s.db, row)
	}

	var row conditionRow
	if existing != nil {
		row = *existing
	} else {
		row = conditionRow{Key: spec.Key}
	}
	freshActivation := existing == nil || !existing.Active
	row.Active = true
	row.Severity = spec.Severity
	row.Title = spec.Title
	row.Message = spec.Message

	needsNotify := false
	switch {
	case freshActivation:
		row.ActiveSince = &nowMs
		row.Notified = false
		row.LastNotified = nil
		row.LastEventID = nil
		needsNotify = true
	case !existing.Notified:
		needsNotify = true
	case s.cfg.CooldownSeconds > 0 && existing.LastNotified != nil &&
		nowMs-*existing.LastNotified >= int64(s.cfg.CooldownSeconds)*1000:
		needsNotify = true
	}
	if needsNotify && s.deliveryAvailable(ctx) && severityAtLeast(spec.Severity, s.cfg.MinSeverity) {
		eventID := fmt.Sprintf("%s.high:%s:%d", spec.EventType, spec.Key, nowMs)
		metadata := mergeMetadata(map[string]any{"condition": spec.Key, "metric": spec.EventType, "state": "active"}, spec.Metadata)
		event := s.buildEvent(now, eventID, spec.EventType+".high", spec.Severity, spec.Title, spec.Message, metadata)
		inserted, err := s.enqueueLocked(ctx, event, false)
		if err != nil {
			return err
		}
		if inserted {
			row.Notified = true
			row.LastNotified = &nowMs
			row.LastEventID = &eventID
		}
	}
	row.UpdatedAt = nowMs
	return saveConditionRow(ctx, s.db, &row)
}

func (s *Service) checkHostConditionsLocked(ctx context.Context, health hostfacts.Health) error {
	now := s.now()

	// Memory percentage from hostfacts (UsedBytes / TotalBytes).
	if memory := health.Memory; memory != nil && memory.TotalBytes != nil && *memory.TotalBytes > 0 && memory.UsedBytes != nil {
		threshold := s.cfg.MemoryPercent
		percent := float64(*memory.UsedBytes) / float64(*memory.TotalBytes) * 100
		spec := conditionSpec{
			Key: "health.memory", EventType: "health.memory", Severity: SeverityWarning,
			Title:            "内存使用率过高",
			Message:          fmt.Sprintf("内存使用率为 %.1f%%，已达到阈值 %.1f%%。", percent, threshold),
			RecoveryTitle:    "内存使用率已恢复",
			RecoveryMessage:  fmt.Sprintf("内存使用率已回落至阈值以下（当前 %.1f%%，阈值 %.1f%%）。", percent, threshold),
			Active:           boolPtr(percent >= threshold),
			Metadata:         map[string]any{"metric": "memory", "percent": round2(percent), "thresholdPercent": threshold, "usedBytes": *memory.UsedBytes, "totalBytes": *memory.TotalBytes},
			RecoveryMetadata: map[string]any{"metric": "memory", "percent": round2(percent), "thresholdPercent": threshold},
		}
		if err := s.applyConditionLocked(ctx, spec, now); err != nil {
			return err
		}
	}

	// Root and /config disk usage percentages.
	disks := []struct {
		key   string
		label string
		usage *hostfacts.DiskUsage
	}{
		{"health.disk.root", "根分区", health.Disks.Root},
		{"health.disk.config", "配置分区", health.Disks.Config},
	}
	for _, disk := range disks {
		if disk.usage == nil || disk.usage.UsedPercent == nil {
			continue
		}
		threshold := s.cfg.DiskPercent
		percent := *disk.usage.UsedPercent
		path := disk.usage.Path
		if path == "" {
			path = "/"
		}
		spec := conditionSpec{
			Key: disk.key, EventType: "health.disk", Severity: SeverityWarning,
			Title:            disk.label + "磁盘使用率过高",
			Message:          fmt.Sprintf("%s（%s）磁盘使用率为 %.1f%%，已达到阈值 %.1f%%。", disk.label, path, percent, threshold),
			RecoveryTitle:    disk.label + "磁盘使用率已恢复",
			RecoveryMessage:  fmt.Sprintf("%s（%s）磁盘使用率已回落至阈值以下（当前 %.1f%%，阈值 %.1f%%）。", disk.label, path, percent, threshold),
			Active:           boolPtr(percent >= threshold),
			Metadata:         map[string]any{"metric": "disk", "path": path, "percent": round2(percent), "thresholdPercent": threshold},
			RecoveryMetadata: map[string]any{"metric": "disk", "path": path, "percent": round2(percent), "thresholdPercent": threshold},
		}
		if err := s.applyConditionLocked(ctx, spec, now); err != nil {
			return err
		}
	}

	// Hottest readable temperature sensor.
	if health.MaxTemperatureCelsius != nil {
		threshold := s.cfg.TemperatureC
		celsius := *health.MaxTemperatureCelsius
		metadata := map[string]any{"metric": "temperature", "celsius": round2(celsius), "thresholdC": threshold}
		if len(health.Temperatures) > 0 {
			hottest := health.Temperatures[0]
			for _, reading := range health.Temperatures[1:] {
				if reading.Celsius > hottest.Celsius {
					hottest = reading
				}
			}
			metadata["sensor"] = hottest.Source
			if hottest.Label != "" {
				metadata["sensorLabel"] = hottest.Label
			}
		}
		spec := conditionSpec{
			Key: "health.temperature", EventType: "health.temperature", Severity: SeverityWarning,
			Title:            "主机温度过高",
			Message:          fmt.Sprintf("最高传感器温度为 %.1f°C，已达到阈值 %.1f°C。", celsius, threshold),
			RecoveryTitle:    "主机温度已恢复",
			RecoveryMessage:  fmt.Sprintf("最高传感器温度已回落至阈值以下（当前 %.1f°C，阈值 %.1f°C）。", celsius, threshold),
			Active:           boolPtr(celsius >= threshold),
			Metadata:         metadata,
			RecoveryMetadata: map[string]any{"metric": "temperature", "celsius": round2(celsius), "thresholdC": threshold},
		}
		if err := s.applyConditionLocked(ctx, spec, now); err != nil {
			return err
		}
	}

	// EDAC uncorrectable memory errors (> 0 raises a critical condition).
	if edac := health.EDAC; edac != nil {
		uncorrectable := uint64(0)
		known := false
		if edac.UncorrectableErrors != nil {
			uncorrectable = *edac.UncorrectableErrors
			known = true
		} else {
			for _, controller := range edac.Controllers {
				if controller.UncorrectableErrors != nil {
					uncorrectable += *controller.UncorrectableErrors
					known = true
				}
			}
		}
		if known {
			metadata := map[string]any{"metric": "edac", "uncorrectable": uncorrectable}
			if edac.CorrectableErrors != nil {
				metadata["correctable"] = *edac.CorrectableErrors
			}
			spec := conditionSpec{
				Key: "health.edac", EventType: "health.edac", Severity: SeverityCritical,
				Title:            "内存出现不可纠正 ECC 错误",
				Message:          fmt.Sprintf("EDAC 检测到 %d 次不可纠正内存错误，请立即检查硬件。", uncorrectable),
				RecoveryTitle:    "内存不可纠正 ECC 错误已清零",
				RecoveryMessage:  "EDAC 不可纠正内存错误计数当前为 0，请结合硬件日志确认原因。",
				Active:           boolPtr(uncorrectable > 0),
				Metadata:         metadata,
				RecoveryMetadata: map[string]any{"metric": "edac", "uncorrectable": 0},
			}
			if err := s.applyConditionLocked(ctx, spec, now); err != nil {
				return err
			}
		}
	}
	return nil
}
