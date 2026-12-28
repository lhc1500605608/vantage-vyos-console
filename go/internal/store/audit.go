package store

import (
	"database/sql"
	"errors"
	"time"

	"vantage/internal/model"
)

// AuditEntry mirrors the fields written by server/audit/trail.ts. Empty Detail/IP are stored as NULL.
type AuditEntry struct {
	ActorID   *int64
	ActorName string
	Action    string
	Target    string
	Result    string
	Detail    string
	IP        string
}

type AuditTrail struct {
	db *sql.DB
}

func NewAuditTrail(db *sql.DB) *AuditTrail { return &AuditTrail{db: db} }

func nowMillis() int64 { return time.Now().UnixMilli() }

func truncateRunes(value string, max int) string {
	runes := []rune(value)
	if len(runes) <= max {
		return value
	}
	return string(runes[:max])
}

func (t *AuditTrail) Log(entry AuditEntry) error {
	result := entry.Result
	if result != "failure" {
		result = "success"
	}
	var detail any
	if entry.Detail != "" {
		detail = truncateRunes(entry.Detail, 500)
	}
	var ip any
	if entry.IP != "" {
		ip = entry.IP
	}
	var actorID any
	if entry.ActorID != nil {
		actorID = *entry.ActorID
	}
	_, err := t.db.Exec(
		`INSERT INTO audit_log(ts, actor_id, actor_name, action, target, result, detail, ip)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		time.Now().UnixMilli(),
		actorID,
		truncateRunes(entry.ActorName, 80),
		truncateRunes(entry.Action, 80),
		truncateRunes(entry.Target, 200),
		result,
		detail,
		ip,
	)
	return err
}

func (t *AuditTrail) List(page, pageSize int64) (model.AuditLogPage, error) {
	if pageSize > 100 {
		pageSize = 100
	}
	if pageSize < 1 {
		pageSize = 1
	}
	if page < 1 {
		page = 1
	}
	out := model.AuditLogPage{Items: []model.AuditLogEntry{}, Page: page}
	if err := t.db.QueryRow("SELECT COUNT(*) AS n FROM audit_log").Scan(&out.Total); err != nil {
		return out, err
	}
	rows, err := t.db.Query(
		"SELECT id, ts, actor_name, action, target, result, detail, ip FROM audit_log ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
		pageSize, (page-1)*pageSize,
	)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var item model.AuditLogEntry
		var detail, ip sql.NullString
		if err := rows.Scan(&item.ID, &item.TS, &item.ActorName, &item.Action, &item.Target, &item.Result, &detail, &ip); err != nil {
			return out, err
		}
		if detail.Valid {
			v := detail.String
			item.Detail = &v
		}
		if ip.Valid {
			v := ip.String
			item.IP = &v
		}
		out.Items = append(out.Items, item)
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	if out.Total == 0 {
		out.TotalPages = 0
	} else {
		out.TotalPages = (out.Total + pageSize - 1) / pageSize
	}
	return out, nil
}

// Prune bounds the security audit trail by retention and total row count (Node pruneAuditLog).
func PruneAuditLog(db *sql.DB, retentionDays, maxRows int) (int64, error) {
	cutoff := time.Now().UnixMilli() - int64(retentionDays)*86400000
	res, err := db.Exec("DELETE FROM audit_log WHERE ts < ?", cutoff)
	if err != nil {
		return 0, err
	}
	removed, _ := res.RowsAffected()
	var total int64
	if err := db.QueryRow("SELECT COUNT(*) AS n FROM audit_log").Scan(&total); err != nil {
		return removed, err
	}
	if total > int64(maxRows) {
		res2, err := db.Exec("DELETE FROM audit_log WHERE id NOT IN (SELECT id FROM audit_log ORDER BY ts DESC, id DESC LIMIT ?)", maxRows)
		if err != nil {
			return removed, err
		}
		n, _ := res2.RowsAffected()
		removed += n
	}
	return removed, nil
}

var errNotFound = errors.New("not found")
