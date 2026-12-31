package changes

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Actor identifies the authenticated user driving a change transition.
type Actor struct {
	ID          int64
	DisplayName string
	Role        string
}

// Options configures the change engine.
type Options struct {
	// ConfirmSeconds is the configured confirmation window (default 90, clamped to 1..600).
	ConfirmSeconds int
	// Audit receives change.* audit entries. Nil disables auditing.
	Audit AuditSink
	// Now overrides the clock for tests. Defaults to time.Now.
	Now func() time.Time
}

// Service implements the staged-change workflow: stage, apply, confirm, discard,
// automatic rollback on expiry and recovery of unconfirmed changes after restart.
// All transitions are serialized.
type Service struct {
	db             *sql.DB
	router         Router
	audit          AuditSink
	confirmSeconds int
	now            func() time.Time

	mu       sync.Mutex
	timers   map[string]*time.Timer
	closed   bool
	recovery chan struct{}
}

const changeColumns = `id, kind, title, summary, risk, diff_text, operations_json, action_json, status,
	actor_id, actor_name, created_at, applied_at, confirm_deadline, confirmed_at, resolved_at, snapshot_json, note`

// NewService builds a change engine over db and router. The caller opens the
// database (and its schema); Service never opens its own connection.
func NewService(db *sql.DB, router Router, opts Options) *Service {
	confirm := opts.ConfirmSeconds
	if confirm <= 0 {
		confirm = 90
	}
	if confirm > 600 {
		confirm = 600
	}
	clock := opts.Now
	if clock == nil {
		clock = time.Now
	}
	return &Service{
		db:             db,
		router:         router,
		audit:          opts.Audit,
		confirmSeconds: confirm,
		now:            clock,
		timers:         make(map[string]*time.Timer),
	}
}

func (s *Service) nowMs() int64 { return s.now().UnixMilli() }

func (s *Service) confirmWindow() (seconds int, minutes int) {
	return ConfirmWindow(s.router.Mode(), s.confirmSeconds)
}

type scanner interface {
	Scan(dest ...any) error
}

func scanStored(sc scanner) (*StoredChange, error) {
	var (
		stored                                  StoredChange
		opsJSON, actionJSON                     string
		actorID                                 sql.NullInt64
		appliedAt, confirmDeadline, confirmedAt sql.NullInt64
		resolvedAt                              sql.NullInt64
		snapshotJSON, note                      sql.NullString
	)
	err := sc.Scan(
		&stored.ID, &stored.Kind, &stored.Title, &stored.Summary, &stored.Risk, &stored.Diff, &opsJSON, &actionJSON, &stored.Status,
		&actorID, &stored.ActorName, &stored.CreatedAt, &appliedAt, &confirmDeadline, &confirmedAt, &resolvedAt, &snapshotJSON, &note,
	)
	if err != nil {
		return nil, err
	}
	var ops []json.RawMessage
	if json.Unmarshal([]byte(opsJSON), &ops) == nil {
		stored.OperationsCount = len(ops)
	}
	stored.ActorID = nullInt64Ptr(actorID)
	stored.AppliedAt = nullInt64Ptr(appliedAt)
	stored.ConfirmDeadline = nullInt64Ptr(confirmDeadline)
	stored.ConfirmedAt = nullInt64Ptr(confirmedAt)
	stored.ResolvedAt = nullInt64Ptr(resolvedAt)
	stored.SnapshotJSON = nullStringPtr(snapshotJSON)
	stored.Note = nullStringPtr(note)
	if err := json.Unmarshal([]byte(actionJSON), &stored.Action); err != nil {
		return nil, fmt.Errorf("decode stored action: %w", err)
	}
	return &stored, nil
}

func nullInt64Ptr(v sql.NullInt64) *int64 {
	if !v.Valid {
		return nil
	}
	out := v.Int64
	return &out
}

func nullStringPtr(v sql.NullString) *string {
	if !v.Valid {
		return nil
	}
	out := v.String
	return &out
}

func (s *Service) getStored(ctx context.Context, id string) (*StoredChange, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+changeColumns+` FROM changes WHERE id = ?`, id)
	stored, err := scanStored(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, NewAppError(404, "NOT_FOUND", "未找到该配置变更。")
	}
	if err != nil {
		return nil, err
	}
	return stored, nil
}

func toPublic(stored *StoredChange) *ChangeRecord {
	record := stored.ChangeRecord
	return &record
}

func (s *Service) queryRecords(ctx context.Context, query string, args ...any) ([]ChangeRecord, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	records := make([]ChangeRecord, 0)
	for rows.Next() {
		stored, err := scanStored(rows)
		if err != nil {
			return nil, err
		}
		records = append(records, stored.ChangeRecord)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return records, nil
}

// ReservedFirewallRuleIDs lists rule numbers referenced by staged changes so
// the automatic client-policy engine does not collide with a pending draft.
func (s *Service) ReservedFirewallRuleIDs(ctx context.Context) []int {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.QueryContext(ctx, `SELECT operations_json FROM changes WHERE status = 'staged'`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	seen := map[int]bool{}
	ids := []int{}
	for rows.Next() {
		var raw string
		if rows.Scan(&raw) != nil {
			continue
		}
		var ops []VyosOp
		if json.Unmarshal([]byte(raw), &ops) != nil {
			continue
		}
		for _, op := range ops {
			path := op.Path
			if len(path) < 6 || path[0] != "firewall" || path[3] != "filter" || path[4] != "rule" {
				continue
			}
			id, err := strconv.Atoi(path[5])
			if err != nil || id < 1 || seen[id] {
				continue
			}
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids
}

// State returns staged changes, the pending confirmation (if any), history and
// the effective confirmation window for GET /api/changes.
func (s *Service) State(ctx context.Context) (*ChangesState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stateLocked(ctx)
}

func (s *Service) stateLocked(ctx context.Context) (*ChangesState, error) {
	staged, err := s.queryRecords(ctx, `SELECT `+changeColumns+` FROM changes WHERE status = 'staged' ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	var pending *ChangeRecord
	row := s.db.QueryRowContext(ctx, `SELECT `+changeColumns+` FROM changes WHERE status = 'pending_confirm' ORDER BY applied_at DESC LIMIT 1`)
	pendingStored, err := scanStored(row)
	if err == nil {
		pending = toPublic(pendingStored)
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	history, err := s.queryRecords(ctx,
		`SELECT `+changeColumns+` FROM changes WHERE status IN ('applied', 'discarded', 'reverted') ORDER BY COALESCE(resolved_at, confirmed_at, created_at) DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	seconds, _ := s.confirmWindow()
	return &ChangesState{Staged: staged, PendingConfirm: pending, History: history, ConfirmSeconds: seconds}, nil
}

// Stage validates input against the router state and stores it as a staged change.
func (s *Service) Stage(ctx context.Context, input json.RawMessage, actor Actor, ip string) (*ChangeRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var title, status string
	err := s.db.QueryRowContext(ctx,
		`SELECT title, status FROM changes WHERE status IN ('staged', 'pending_confirm') ORDER BY created_at DESC LIMIT 1`).Scan(&title, &status)
	if err == nil {
		if status == StatusPendingConfirm {
			return nil, NewAppError(409, "CHANGE_IN_PROGRESS", "有一项更改正在等待确认保留，请先确认或等待自动回滚后再暂存新的更改。")
		}
		return nil, Errorf(409, "CHANGE_IN_PROGRESS", "已有待应用的更改「%s」，请先应用或放弃后再暂存新的更改。", title)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	prepared, err := s.router.PrepareChange(ctx, input)
	if err != nil {
		return nil, err
	}
	now := s.nowMs()
	id := "chg-" + randomUUID()
	opsJSON, err := json.Marshal(prepared.Operations)
	if err != nil {
		return nil, err
	}
	if prepared.Operations == nil {
		opsJSON = []byte("[]")
	}
	actionJSON, err := json.Marshal(prepared.Action)
	if err != nil {
		return nil, err
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO changes(id, kind, title, summary, risk, diff_text, operations_json, action_json, status, actor_id, actor_name, created_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, 'staged', ?, ?, ?)`,
		id, prepared.Kind, prepared.Title, prepared.Summary, prepared.Risk, prepared.Diff, string(opsJSON), string(actionJSON),
		nullableActorID(actor), actor.DisplayName, now,
	)
	if err != nil {
		return nil, err
	}
	s.logAudit(ctx, AuditEntry{
		ActorID: actorIDPtr(actor), ActorName: actor.DisplayName, Action: "change.staged", Target: prepared.Title,
		Detail: fmt.Sprintf("%d 项配置操作 · %s", len(prepared.Operations), prepared.Summary), IP: ip,
	})
	stored, err := s.getStored(ctx, id)
	if err != nil {
		return nil, err
	}
	return toPublic(stored), nil
}

func nullableActorID(actor Actor) any {
	if actor.ID > 0 {
		return actor.ID
	}
	return nil
}

// Apply executes a staged change on the router and arms the confirmation timer.
func (s *Service) Apply(ctx context.Context, id string, actor Actor, ip string) (*ChangeRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	stored, err := s.getStored(ctx, id)
	if err != nil {
		return nil, err
	}
	if stored.Status != StatusStaged {
		return nil, NewAppError(409, "INVALID_STATE", "该变更已不在待应用状态。")
	}
	var otherID, otherTitle string
	err = s.db.QueryRowContext(ctx, `SELECT id, title FROM changes WHERE status = 'pending_confirm' LIMIT 1`).Scan(&otherID, &otherTitle)
	if err == nil {
		return nil, Errorf(409, "CONFIRM_IN_PROGRESS", "请先确认或等待当前生效中的更改结束：%s。", otherTitle)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	result, err := s.router.ApplyChange(ctx, stored)
	if err != nil {
		s.logAudit(ctx, AuditEntry{
			ActorID: actorIDPtr(actor), ActorName: actor.DisplayName, Action: "change.apply_failed", Target: stored.Title,
			Result: "failure", Detail: err.Error(), IP: ip,
		})
		var appErr *AppError
		if errors.As(err, &appErr) {
			return nil, err
		}
		return nil, Errorf(502, "ROUTER_APPLY_FAILED", "路由器未能应用该变更：%s", err.Error())
	}

	now := s.nowMs()
	seconds, _ := s.confirmWindow()
	deadline := now + int64(seconds)*1000
	var snapshot any
	if result.Snapshot != nil {
		snapshot = *result.Snapshot
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE changes SET status = 'pending_confirm', applied_at = ?, confirm_deadline = ?, snapshot_json = ? WHERE id = ? AND status = 'staged'`,
		now, deadline, snapshot, id)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, NewAppError(500, "CHANGE_STATE_CONFLICT", "路由器已接受变更，但本地状态写入冲突；请立即核对路由器运行配置。")
	}
	s.scheduleExpiry(id, time.Duration(seconds)*time.Second)
	s.logAudit(ctx, AuditEntry{
		ActorID: actorIDPtr(actor), ActorName: actor.DisplayName, Action: "change.applied", Target: stored.Title,
		Detail: fmt.Sprintf("%d 秒内等待确认保留", seconds), IP: ip,
	})
	updated, err := s.getStored(ctx, id)
	if err != nil {
		return nil, err
	}
	return toPublic(updated), nil
}

// Confirm makes the applied change persistent and cancels the rollback timer.
func (s *Service) Confirm(ctx context.Context, id string, actor Actor, ip string) (*ConfirmResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	stored, err := s.getStored(ctx, id)
	if err != nil {
		return nil, err
	}
	if stored.Status != StatusPendingConfirm {
		return nil, NewAppError(409, "INVALID_STATE", "该变更当前不需要确认，或已自动回滚。")
	}
	if stored.ConfirmDeadline != nil && *stored.ConfirmDeadline <= s.nowMs() {
		if err := s.expireCoreLocked(ctx, id); err != nil {
			return nil, err
		}
		return nil, NewAppError(409, "CONFIRM_EXPIRED", "确认已超时，路由器已回滚到应用前配置。")
	}
	warnings, err := s.router.ConfirmChange(ctx, stored)
	if err != nil {
		var appErr *AppError
		if errors.As(err, &appErr) {
			if appErr.Code == "CONFIRM_EXPIRED" {
				// The router backend (for example guardd) already rolled the change back.
				if expireErr := s.expireCoreLocked(ctx, id); expireErr != nil {
					return nil, expireErr
				}
			}
			return nil, err
		}
		return nil, Errorf(502, "ROUTER_CONFIRM_FAILED", "无法确认或保存配置：%s", err.Error())
	}
	if warnings == nil {
		warnings = []string{}
	}
	s.stopTimer(id)
	now := s.nowMs()
	var note any
	if len(warnings) > 0 {
		note = truncateRunes(strings.Join(warnings, "；"), 500)
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE changes SET status = 'applied', confirmed_at = ?, resolved_at = ?, note = ? WHERE id = ? AND status = 'pending_confirm'`,
		now, now, note, id)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, NewAppError(500, "CHANGE_STATE_CONFLICT", "路由器已确认变更，但本地状态写入冲突；请立即核对路由器启动配置。")
	}
	detail := "更改已确认并保存"
	if len(warnings) > 0 {
		detail = strings.Join(warnings, "；")
	}
	s.logAudit(ctx, AuditEntry{
		ActorID: actorIDPtr(actor), ActorName: actor.DisplayName, Action: "change.confirmed", Target: stored.Title, Detail: detail, IP: ip,
	})
	updated, err := s.getStored(ctx, id)
	if err != nil {
		return nil, err
	}
	return &ConfirmResult{Change: toPublic(updated), Warnings: warnings}, nil
}

// Discard drops a staged change that has not been applied.
func (s *Service) Discard(ctx context.Context, id string, actor Actor, ip string) (*ChangeRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	stored, err := s.getStored(ctx, id)
	if err != nil {
		return nil, err
	}
	if stored.Status != StatusStaged {
		return nil, NewAppError(409, "INVALID_STATE", "只有尚未应用的更改可以放弃。")
	}
	now := s.nowMs()
	res, err := s.db.ExecContext(ctx, `UPDATE changes SET status = 'discarded', resolved_at = ? WHERE id = ? AND status = 'staged'`, now, id)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, NewAppError(409, "INVALID_STATE", "该变更已不在待应用状态。")
	}
	s.logAudit(ctx, AuditEntry{
		ActorID: actorIDPtr(actor), ActorName: actor.DisplayName, Action: "change.discarded", Target: stored.Title, IP: ip,
	})
	updated, err := s.getStored(ctx, id)
	if err != nil {
		return nil, err
	}
	return toPublic(updated), nil
}

func (s *Service) stopTimer(id string) {
	if timer, ok := s.timers[id]; ok {
		timer.Stop()
		delete(s.timers, id)
	}
}

func (s *Service) scheduleExpiry(id string, delay time.Duration) {
	s.stopTimer(id)
	timer := time.AfterFunc(delay+60*time.Millisecond, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.closed {
			return
		}
		delete(s.timers, id)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		if err := s.expireCoreLocked(ctx, id); err != nil {
			log.Printf("vantage: expire change %s: %v", id, err)
		}
	})
	s.timers[id] = timer
}

// Expire rolls back a pending change if its confirmation window has passed.
func (s *Service) Expire(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.expireCoreLocked(ctx, id)
}

func (s *Service) expireCoreLocked(ctx context.Context, id string) error {
	stored, err := s.getStored(ctx, id)
	if err != nil {
		return err
	}
	if stored.Status != StatusPendingConfirm {
		return nil
	}
	s.stopTimer(id)
	note := "超过确认时限，已自动回滚到应用前配置"
	result := "success"
	if err := s.router.RevertChange(ctx, stored, stored.SnapshotJSON); err != nil {
		note = "超过确认时限，自动回滚时出现异常：" + err.Error()
		result = "failure"
	}
	now := s.nowMs()
	res, err := s.db.ExecContext(ctx, `UPDATE changes SET status = 'reverted', resolved_at = ?, note = ? WHERE id = ? AND status = 'pending_confirm'`, now, note, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil
	}
	s.logAudit(ctx, AuditEntry{
		ActorName: "系统", Action: "change.reverted", Target: stored.Title, Result: result, Detail: note,
	})
	return nil
}

// Initialize recovers unconfirmed changes left behind by a previous process.
// In live mode the recovery runs in the background under the change lock so a
// slow rollback verification does not block startup; other transitions queue
// behind it. Demo recovery is synchronous.
func (s *Service) Initialize(ctx context.Context) error {
	s.mu.Lock()
	if s.router.Mode() == ModeLive {
		done := make(chan struct{})
		s.recovery = done
		go func() {
			defer close(done)
			defer s.mu.Unlock()
			if err := s.recoverPendingLocked(ctx); err != nil {
				s.reportRecoveryFailure(ctx, err)
			}
		}()
		return nil
	}
	defer s.mu.Unlock()
	return s.recoverPendingLocked(ctx)
}

// WhenIdle waits for any background startup recovery to settle.
func (s *Service) WhenIdle(ctx context.Context) error {
	s.mu.Lock()
	done := s.recovery
	s.mu.Unlock()
	if done == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Service) reportRecoveryFailure(ctx context.Context, err error) {
	// A clean service stop cancels startup recovery. That is not a rollback failure and must not
	// pollute the operator audit trail with a misleading RESCUE warning.
	if ctx.Err() != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
		log.Printf("[vantage] pending change recovery stopped during service shutdown")
		return
	}
	log.Printf("[vantage] pending change recovery failed: %s", err.Error())
	s.logAudit(ctx, AuditEntry{
		ActorName: "系统", Action: "change.reverted", Target: "服务重启恢复未确认变更", Result: "failure",
		Detail: "服务重启恢复未确认变更时出现未处理异常，请立即通过带外通道（SSH/串口/本地控制台）检查路由器：" + err.Error(),
	})
}

func (s *Service) recoverPendingLocked(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT `+changeColumns+` FROM changes WHERE status = 'pending_confirm'`)
	if err != nil {
		return err
	}
	var pending []*StoredChange
	for rows.Next() {
		stored, err := scanStored(rows)
		if err != nil {
			rows.Close()
			return err
		}
		pending = append(pending, stored)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	for _, stored := range pending {
		note := "服务重启时未确认，已自动回滚到应用前配置"
		result := "success"
		detail := "服务重启时发现未确认的变更，已自动回滚"
		if err := s.router.RevertChange(ctx, stored, stored.SnapshotJSON); err != nil {
			note = "服务重启时发现未确认变更，自动回滚核对异常：" + err.Error() +
				"。未能确认路由器已恢复到应用前配置，请立即通过带外通道（SSH/串口/本地控制台）检查设备。"
			result = "failure"
			detail = note
		}
		res, err := s.db.ExecContext(ctx,
			`UPDATE changes SET status = 'reverted', resolved_at = ?, note = ? WHERE id = ? AND status = 'pending_confirm'`,
			s.nowMs(), note, stored.ID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			continue
		}
		s.logAudit(ctx, AuditEntry{ActorName: "系统", Action: "change.reverted", Target: stored.Title, Result: result, Detail: detail})
	}
	return nil
}

// CanDiscard reports whether actor may discard the given change: admins may
// discard any staged change, operators only their own.
func (s *Service) CanDiscard(change *ChangeRecord, actor Actor) bool {
	if actor.Role == "admin" {
		return true
	}
	return actor.Role == "operator" && change.ActorID != nil && *change.ActorID == actor.ID
}

// Close stops outstanding confirmation timers. Pending rows stay pending in the
// database and are rolled back by Initialize on the next start.
func (s *Service) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	for id, timer := range s.timers {
		timer.Stop()
		delete(s.timers, id)
	}
}
