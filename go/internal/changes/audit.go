package changes

import (
	"context"
	"database/sql"
	"time"
)

func nowMillis() int64 { return time.Now().UnixMilli() }

// AuditEntry mirrors the fields of Node's AuditTrailInput. Result defaults to
// "success" when empty.
type AuditEntry struct {
	ActorID   *int64
	ActorName string
	Action    string
	Target    string
	Result    string
	Detail    string
	IP        string
}

// AuditSink receives audit-trail entries for change workflow transitions.
// Implementations must be safe for concurrent use.
type AuditSink interface {
	Log(ctx context.Context, entry AuditEntry)
}

// AuditSinkFunc adapts a function to AuditSink.
type AuditSinkFunc func(ctx context.Context, entry AuditEntry)

// Log implements AuditSink.
func (f AuditSinkFunc) Log(ctx context.Context, entry AuditEntry) { f(ctx, entry) }

// SQLAuditSink writes directly to the audit_log table using the same column
// layout and truncation limits as the Node audit trail. It is a convenience for
// wiring the change engine without depending on the core audit package.
type SQLAuditSink struct {
	db *sql.DB
}

// NewSQLAuditSink returns an AuditSink backed by the audit_log table.
func NewSQLAuditSink(db *sql.DB) *SQLAuditSink { return &SQLAuditSink{db: db} }

// Log implements AuditSink.
func (s *SQLAuditSink) Log(ctx context.Context, entry AuditEntry) {
	if s == nil || s.db == nil {
		return
	}
	result := entry.Result
	if result == "" {
		result = "success"
	}
	var actorID any
	if entry.ActorID != nil {
		actorID = *entry.ActorID
	}
	var detail any
	if entry.Detail != "" {
		detail = truncateRunes(entry.Detail, 500)
	}
	var ip any
	if entry.IP != "" {
		ip = entry.IP
	}
	_, _ = s.db.ExecContext(ctx,
		`INSERT INTO audit_log(ts, actor_id, actor_name, action, target, result, detail, ip) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		nowMillis(), actorID, truncateRunes(entry.ActorName, 80), truncateRunes(entry.Action, 80),
		truncateRunes(entry.Target, 200), result, detail, ip,
	)
}

func (s *Service) logAudit(ctx context.Context, entry AuditEntry) {
	if s.audit == nil {
		return
	}
	s.audit.Log(ctx, entry)
}

func actorIDPtr(actor Actor) *int64 {
	if actor.ID > 0 {
		id := actor.ID
		return &id
	}
	return nil
}
