package alerts

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"
)

const (
	auditWatermarkKey   = "audit_last_id"
	changesWatermarkKey = "changes_last_resolved_at"
	changeScanBatch     = 200
)

func truncateRunes(value string, max int) string {
	if max <= 0 {
		return ""
	}
	runes := []rune(value)
	if len(runes) <= max {
		return value
	}
	if max == 1 {
		return "…"
	}
	return string(runes[:max-1]) + "…"
}

// checkChangeSignalsLocked reads new change-related rows from the existing
// audit_log and changes tables. Watermarks live in alerts_state so restarts do
// not replay old history, and deterministic event ids deduplicate repeated
// scans. The first run establishes baselines and emits nothing for old rows.
func (s *Service) checkChangeSignalsLocked(ctx context.Context) error {
	suppressUntil, err := s.guardRollbackSuppressUntil(ctx)
	if err != nil {
		return err
	}
	if err := s.checkAuditSignalsLocked(ctx, suppressUntil); err != nil {
		return err
	}
	return s.checkChangesTableSignalsLocked(ctx, suppressUntil)
}

type auditSignalRow struct {
	id                    int64
	ts                    int64
	actor, action, target string
	result, detail        string
}

func (s *Service) checkAuditSignalsLocked(ctx context.Context, suppressUntil int64) error {
	raw, ok, err := getState(ctx, s.db, auditWatermarkKey)
	if err != nil {
		return err
	}
	if !ok {
		var maxID int64
		if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM audit_log`).Scan(&maxID); err != nil {
			return err
		}
		return setState(ctx, s.db, auditWatermarkKey, strconv.FormatInt(maxID, 10))
	}
	lastID, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || lastID < 0 {
		lastID = 0
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, ts, actor_name, action, target, result, COALESCE(detail, '')
		FROM audit_log WHERE id > ? ORDER BY id LIMIT ?`, lastID, changeScanBatch)
	if err != nil {
		return err
	}
	batch := make([]auditSignalRow, 0, 16)
	for rows.Next() {
		var row auditSignalRow
		if err := rows.Scan(&row.id, &row.ts, &row.actor, &row.action, &row.target, &row.result, &row.detail); err != nil {
			rows.Close()
			return err
		}
		batch = append(batch, row)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	now := s.now()
	nowMs := now.UnixMilli()
	maxID := lastID
	for _, row := range batch {
		if row.id > maxID {
			maxID = row.id
		}
		eventID := fmt.Sprintf("audit:%d", row.id)
		metadata := map[string]any{
			"source": "audit_log", "auditId": row.id, "action": row.action, "result": row.result,
			"actor": truncateRunes(row.actor, 80), "target": truncateRunes(row.target, 200), "detail": truncateRunes(row.detail, 300),
		}
		switch {
		case row.action == "change.apply_failed":
			event := s.buildEvent(now, eventID, "change.apply_failed", SeverityCritical, "配置变更应用失败",
				fmt.Sprintf("变更「%s」应用失败：%s", truncateRunes(row.target, 120), truncateRunes(row.detail, 300)), metadata)
			if _, err := s.enqueueLocked(ctx, event, false); err != nil {
				return err
			}
		case row.action == "change.reverted" && row.result == "failure":
			// A fresh direct guardd ROLLED_BACK/RESCUE_HOLD alert already covers
			// this rollback; advance the watermark but do not duplicate it.
			if suppressUntil > 0 && nowMs <= suppressUntil {
				continue
			}
			event := s.buildEvent(now, eventID, "change.rollback_failed", SeverityCritical, "配置变更回滚异常",
				fmt.Sprintf("变更「%s」在回滚或恢复时出现异常：%s", truncateRunes(row.target, 120), truncateRunes(row.detail, 300)), metadata)
			inserted, err := s.enqueueLocked(ctx, event, false)
			if err != nil {
				return err
			}
			if inserted {
				if err := s.noteDBRollbackEmitted(ctx, nowMs); err != nil {
					return err
				}
			}
		}
	}
	if maxID > lastID {
		return setState(ctx, s.db, auditWatermarkKey, strconv.FormatInt(maxID, 10))
	}
	return nil
}

func parseChangesWatermark(raw string) (int64, string, bool) {
	resolvedPart, idPart, found := strings.Cut(raw, "|")
	if !found {
		return 0, "", false
	}
	resolved, err := strconv.ParseInt(resolvedPart, 10, 64)
	if err != nil || resolved < 0 {
		return 0, "", false
	}
	return resolved, idPart, true
}

// changeNoteIndicatesFailure recognizes rollback/recovery failure annotations
// written by changes.Service. Those rows already produce a critical
// change.rollback_failed alert from the audit_log path, so the changes scan
// skips them instead of emitting a duplicate warning.
func changeNoteIndicatesFailure(note string) bool {
	for _, token := range []string{"异常", "失败", "未能确认", "未处理异常", "核对异常"} {
		if strings.Contains(note, token) {
			return true
		}
	}
	return false
}

type changeSignalRow struct {
	id, title, note string
	resolvedAt      int64
}

func (s *Service) checkChangesTableSignalsLocked(ctx context.Context, suppressUntil int64) error {
	raw, ok, err := getState(ctx, s.db, changesWatermarkKey)
	if err != nil {
		return err
	}
	if !ok {
		baseline := "0|"
		var resolvedAt sql.NullInt64
		var id sql.NullString
		err := s.db.QueryRowContext(ctx, `SELECT resolved_at, id FROM changes
			WHERE status = 'reverted' AND resolved_at IS NOT NULL
			ORDER BY resolved_at DESC, id DESC LIMIT 1`).Scan(&resolvedAt, &id)
		if err != nil && err != sql.ErrNoRows {
			return err
		}
		if err == nil && resolvedAt.Valid {
			baseline = fmt.Sprintf("%d|%s", resolvedAt.Int64, id.String)
		}
		return setState(ctx, s.db, changesWatermarkKey, baseline)
	}
	lastResolved, lastID, parsed := parseChangesWatermark(raw)
	if !parsed {
		lastResolved, lastID = 0, ""
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, title, COALESCE(note, ''), resolved_at FROM changes
		WHERE status = 'reverted' AND resolved_at IS NOT NULL
		  AND (resolved_at > ? OR (resolved_at = ? AND id > ?))
		ORDER BY resolved_at, id LIMIT ?`, lastResolved, lastResolved, lastID, changeScanBatch)
	if err != nil {
		return err
	}
	batch := make([]changeSignalRow, 0, 16)
	for rows.Next() {
		var row changeSignalRow
		if err := rows.Scan(&row.id, &row.title, &row.note, &row.resolvedAt); err != nil {
			rows.Close()
			return err
		}
		batch = append(batch, row)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	now := s.now()
	nowMs := now.UnixMilli()
	for _, row := range batch {
		lastResolved, lastID = row.resolvedAt, row.id
		if changeNoteIndicatesFailure(row.note) {
			// Covered by the critical audit_log change.reverted(failure) alert.
			continue
		}
		if suppressUntil > 0 && nowMs <= suppressUntil {
			// A fresh direct guardd ROLLED_BACK/RESCUE_HOLD alert already covers
			// this rollback. The watermark still advances so it is never replayed.
			continue
		}
		eventID := fmt.Sprintf("change:%s:reverted", row.id)
		metadata := map[string]any{
			"source": "changes", "changeId": row.id, "status": "reverted",
			"title": truncateRunes(row.title, 200), "note": truncateRunes(row.note, 300), "resolvedAt": row.resolvedAt,
		}
		event := s.buildEvent(now, eventID, "change.rolled_back", SeverityWarning, "配置变更已自动回滚",
			fmt.Sprintf("变更「%s」未确认或已回滚：%s", truncateRunes(row.title, 120), truncateRunes(row.note, 300)), metadata)
		inserted, err := s.enqueueLocked(ctx, event, false)
		if err != nil {
			return err
		}
		if inserted {
			if err := s.noteDBRollbackEmitted(ctx, nowMs); err != nil {
				return err
			}
		}
	}
	if len(batch) > 0 {
		return setState(ctx, s.db, changesWatermarkKey, fmt.Sprintf("%d|%s", lastResolved, lastID))
	}
	return nil
}
