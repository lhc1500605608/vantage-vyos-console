package alerts

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"vantage/internal/ipc"
)

const (
	guardStatusTimeout            = 1500 * time.Millisecond
	maxGuardResponseBytes         = 64 << 10
	guardSeenKeysKey              = "guard_seen_states"
	guardObservedKey              = "guard_last_observed"
	guardRollbackSuppressUntilKey = "guard_rollback_suppress_until"
	guardDBRollbackEmittedKey     = "guard_db_rollback_emitted_at"
	guardSeenLimit                = 200
)

// Guard status error categories. Errors never contain the socket path or raw
// response bytes, so they are safe to expose as signals.guarddLastError.
var (
	ErrGuardDisabled    = errors.New("guardd status disabled")
	ErrGuardUnsupported = errors.New("guardd status unsupported")
	ErrGuardUnreachable = errors.New("guardd status unreachable")
	ErrGuardTimeout     = errors.New("guardd status timeout")
	ErrGuardOversized   = errors.New("guardd status response oversized")
	ErrGuardMalformed   = errors.New("guardd status malformed")
	ErrGuardRemote      = errors.New("guardd status remote error")
)

// GuardStatus is the sanitized read-only transaction status sampled from
// guardd's API socket `status` operation.
type GuardStatus struct {
	State            string
	TxID             string
	Origin           string
	Active           bool
	OperationSummary string
	Error            string
	Reason           string
	Retries          int
	Deadline         *time.Time
	CreatedAt        *time.Time
	AppliedAt        *time.Time
	RemainingSeconds int64
	ConfirmMinutes   int
}

type socketGuardStatusClient struct {
	socket  string
	timeout time.Duration
	dial    func(ctx context.Context, network, address string) (net.Conn, error)
}

func newSocketGuardStatusClient(socket string) *socketGuardStatusClient {
	timeout := guardStatusTimeout
	return &socketGuardStatusClient{
		socket:  socket,
		timeout: timeout,
		dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{Timeout: timeout}).DialContext(ctx, network, address)
		},
	}
}

// Status performs one bounded, read-only `{"op":"status"}` request on guardd's
// API socket. It enforces a short total timeout, a small response limit and
// returns only categorized errors (never the socket path or raw response).
func (c *socketGuardStatusClient) Status(ctx context.Context) (*GuardStatus, error) {
	if c == nil || strings.TrimSpace(c.socket) == "" {
		return nil, ErrGuardDisabled
	}
	timeout := c.timeout
	if timeout <= 0 {
		timeout = guardStatusTimeout
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dial := c.dial
	if dial == nil {
		dial = (&net.Dialer{Timeout: timeout}).DialContext
	}
	conn, err := dial(dialCtx, "unix", c.socket)
	if err != nil {
		if isTimeoutError(err) || errors.Is(dialCtx.Err(), context.DeadlineExceeded) {
			return nil, ErrGuardTimeout
		}
		return nil, ErrGuardUnreachable
	}
	defer conn.Close()
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write([]byte("{\"op\":\"status\"}\n")); err != nil {
		if isTimeoutError(err) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, ErrGuardTimeout
		}
		return nil, ErrGuardUnreachable
	}
	limited := &io.LimitedReader{R: conn, N: maxGuardResponseBytes + 1}
	reader := bufio.NewReaderSize(limited, 4096)
	line, err := reader.ReadBytes('\n')
	if len(line) > maxGuardResponseBytes {
		return nil, ErrGuardOversized
	}
	if err != nil {
		if isTimeoutError(err) || errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, ErrGuardTimeout
		}
		if !errors.Is(err, io.EOF) || len(bytes.TrimSpace(line)) == 0 {
			return nil, ErrGuardMalformed
		}
	}
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return nil, ErrGuardMalformed
	}
	var resp ipc.Response
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, ErrGuardMalformed
	}
	if !resp.OK {
		switch resp.Code {
		case "FORBIDDEN", "UNKNOWN_OP", "INVALID_REQUEST":
			return nil, ErrGuardUnsupported
		}
		return nil, ErrGuardRemote
	}
	if resp.GuardStatus == nil {
		// Older guardd answered without the safe read-only view: treat as
		// unsupported so callers fall back to the DB signals.
		return nil, ErrGuardUnsupported
	}
	view := resp.GuardStatus
	state := strings.TrimSpace(view.State)
	if state == "" {
		return nil, ErrGuardMalformed
	}
	return &GuardStatus{
		State: state, TxID: view.TxID, Origin: view.Origin, Active: view.Active,
		OperationSummary: view.OperationSummary, Error: view.Error, Reason: view.Reason,
		Retries: view.Retries, Deadline: view.Deadline, CreatedAt: view.CreatedAt, AppliedAt: view.AppliedAt,
		RemainingSeconds: view.RemainingSeconds, ConfirmMinutes: view.ConfirmMinutes,
	}, nil
}

func guardErrorCategory(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrGuardDisabled):
		return "disabled"
	case errors.Is(err, ErrGuardUnsupported):
		return "unsupported_status"
	case errors.Is(err, ErrGuardTimeout):
		return "timeout"
	case errors.Is(err, ErrGuardOversized):
		return "oversized_response"
	case errors.Is(err, ErrGuardMalformed):
		return "malformed_response"
	case errors.Is(err, ErrGuardRemote):
		return "remote_error"
	case errors.Is(err, ErrGuardUnreachable):
		return "unreachable"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	default:
		return "unavailable"
	}
}

var guardPathPattern = regexp.MustCompile(`(^|[\s"'(\[=:])((?:/[A-Za-z0-9._-]+){2,}/?|[A-Za-z]:\\[^\s"']+)`)

// sanitizeGuardText trims, redacts absolute paths and bounds free-form text so
// observed transaction status never carries snapshot/config paths.
func sanitizeGuardText(value string, max int) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	value = guardPathPattern.ReplaceAllString(value, "${1}[redacted-path]")
	value = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' || r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, value)
	value = strings.Join(strings.Fields(value), " ")
	runes := []rune(value)
	if len(runes) > max {
		if max <= 1 {
			return string(runes[:max])
		}
		return string(runes[:max-1]) + "…"
	}
	return value
}

// GuardObservedState is the sanitized last successfully observed guardd
// transaction state, persisted in alerts_state so status and dedupe survive
// restarts.
type GuardObservedState struct {
	State            string `json:"state"`
	TxID             string `json:"txId"`
	Origin           string `json:"origin"`
	Active           bool   `json:"active"`
	OperationSummary string `json:"operationSummary"`
	Error            string `json:"error"`
	Reason           string `json:"reason"`
	Retries          int    `json:"retries"`
	Deadline         *int64 `json:"deadline"`
	CreatedAt        *int64 `json:"createdAt"`
	AppliedAt        *int64 `json:"appliedAt"`
	RemainingSeconds int64  `json:"remainingSeconds"`
	ConfirmMinutes   int    `json:"confirmMinutes"`
	ObservedAt       int64  `json:"observedAt"`
}

func timeToMsPtr(value *time.Time) *int64 {
	if value == nil || value.IsZero() {
		return nil
	}
	ms := value.UnixMilli()
	return &ms
}

func observedFromGuardStatus(status *GuardStatus, observedAt int64) *GuardObservedState {
	return &GuardObservedState{
		State: sanitizeGuardText(status.State, 40), TxID: sanitizeGuardText(status.TxID, 80),
		Origin: sanitizeGuardText(status.Origin, 40), Active: status.Active,
		OperationSummary: sanitizeGuardText(status.OperationSummary, 160),
		Error:            sanitizeGuardText(status.Error, 240), Reason: sanitizeGuardText(status.Reason, 240),
		Retries: status.Retries, Deadline: timeToMsPtr(status.Deadline), CreatedAt: timeToMsPtr(status.CreatedAt),
		AppliedAt: timeToMsPtr(status.AppliedAt), RemainingSeconds: status.RemainingSeconds, ConfirmMinutes: status.ConfirmMinutes,
		ObservedAt: observedAt,
	}
}

// guardRuntimeState is in-memory sampling health shown in signals.
type guardRuntimeState struct {
	supported     *bool
	readable      bool
	lastError     string
	lastCheckAt   int64
	lastSuccessAt int64
}

// checkGuardStatusLocked samples guardd once and maps terminal/commit states to
// alerts. Read failures only update signals (never fabricate a recovery).
func (s *Service) checkGuardStatusLocked(ctx context.Context) error {
	now := s.now()
	nowMs := now.UnixMilli()
	status, err := s.guardStatus(ctx)
	if err == nil && status == nil {
		err = ErrGuardMalformed
	}
	if err != nil {
		category := guardErrorCategory(err)
		s.guardMu.Lock()
		s.guard.readable = false
		s.guard.lastError = category
		if errors.Is(err, ErrGuardDisabled) {
			s.guard.supported = boolPtr(false)
		} else {
			s.guard.lastCheckAt = nowMs
			if errors.Is(err, ErrGuardUnsupported) {
				s.guard.supported = boolPtr(false)
			}
		}
		s.guardMu.Unlock()
		return nil
	}

	observed := observedFromGuardStatus(status, nowMs)
	rawObserved, err := json.Marshal(observed)
	if err != nil {
		return err
	}
	if err := setState(ctx, s.db, guardObservedKey, string(rawObserved)); err != nil {
		return err
	}
	s.guardMu.Lock()
	s.guard.readable = true
	s.guard.supported = boolPtr(true)
	s.guard.lastError = ""
	s.guard.lastCheckAt = nowMs
	s.guard.lastSuccessAt = nowMs
	s.guardMu.Unlock()

	eventType, severity, title, message := guardEventForState(observed)
	if eventType == "" {
		return nil
	}
	key := observed.TxID + "|" + observed.State
	seen, err := loadGuardSeen(ctx, s.db)
	if err != nil {
		return err
	}
	if guardSeenHas(seen, key) {
		return nil
	}
	// Reverse dedupe: a rollback warning from the DB signals may already have
	// alerted within the dedupe window. Skip a duplicate guard.rolled_back
	// warning, but always treat RESCUE_HOLD as a critical escalation.
	if observed.State == "ROLLED_BACK" {
		if dbAt, ok, err := s.guardDBRollbackEmittedAt(ctx); err != nil {
			return err
		} else if ok && dbAt <= nowMs && nowMs-dbAt < s.guardSuppressWindowMs() {
			seen = appendGuardSeen(seen, key)
			return saveGuardSeen(ctx, s.db, seen)
		}
	}
	metadata := map[string]any{
		"source": "guardd", "state": observed.State, "txId": observed.TxID, "origin": observed.Origin,
		"active": observed.Active, "operationSummary": observed.OperationSummary, "error": observed.Error,
		"reason": observed.Reason, "retries": observed.Retries,
	}
	if observed.Deadline != nil {
		metadata["deadline"] = *observed.Deadline
	}
	txPart := observed.TxID
	if txPart == "" {
		txPart = "unknown"
	}
	eventID := "guard:" + txPart + ":" + observed.State
	event := s.buildEvent(now, eventID, eventType, severity, title, message, metadata)
	eligible := s.deliveryAvailable(ctx) && severityAtLeast(severity, s.cfg.MinSeverity)
	inserted, err := s.enqueueLocked(ctx, event, false)
	if err != nil {
		return err
	}
	if !inserted && !eligible {
		// Channel disabled or event below min severity: do not mark seen so a
		// later enabled/lower-threshold service can still report it.
		return nil
	}
	// inserted, or the same deterministic event id was already recorded by an
	// earlier poll/restart (crash between enqueue and seen-watermark save).
	seen = appendGuardSeen(seen, key)
	if err := saveGuardSeen(ctx, s.db, seen); err != nil {
		return err
	}
	if observed.State == "ROLLED_BACK" || observed.State == "RESCUE_HOLD" {
		// Suppress duplicate DB rollback/failure alerts while the direct guardd
		// event is fresh. change.apply_failed is never suppressed.
		until := nowMs + s.guardSuppressWindowMs()
		if err := setState(ctx, s.db, guardRollbackSuppressUntilKey, strconv.FormatInt(until, 10)); err != nil {
			return err
		}
	}
	return nil
}

func guardEventForState(observed *GuardObservedState) (eventType, severity, title, message string) {
	txLabel := observed.TxID
	if txLabel == "" {
		txLabel = "（未知事务）"
	}
	detail := observed.Error
	if detail == "" {
		detail = observed.Reason
	}
	switch observed.State {
	case "RESCUE_HOLD":
		if detail == "" {
			detail = observed.OperationSummary
		}
		if detail == "" {
			detail = "回滚或确认后需要人工检查设备状态"
		}
		return "guard.rescue_hold", SeverityCritical, "guardd 进入 RESCUE_HOLD（需人工介入）",
			fmt.Sprintf("guardd 事务 %s 进入 RESCUE_HOLD：%s", txLabel, truncateRunes(detail, 300))
	case "ROLLED_BACK":
		if detail == "" {
			detail = observed.OperationSummary
		}
		if detail == "" {
			detail = "配置已回滚到应用前状态"
		}
		return "guard.rolled_back", SeverityWarning, "guardd 已回滚配置",
			fmt.Sprintf("guardd 事务 %s 已回滚（ROLLED_BACK）：%s", txLabel, truncateRunes(detail, 300))
	case "COMMITTED":
		message = fmt.Sprintf("guardd 事务 %s 已确认提交（COMMITTED）。", txLabel)
		if observed.OperationSummary != "" {
			message += " " + truncateRunes(observed.OperationSummary, 160)
		}
		return "guard.committed", SeverityInfo, "guardd 事务已确认提交", message
	}
	return "", "", "", ""
}

func (s *Service) guardSuppressWindowMs() int64 {
	seconds := s.cfg.CooldownSeconds
	if seconds < 300 {
		seconds = 300
	}
	return int64(seconds) * 1000
}

func (s *Service) guardRollbackSuppressUntil(ctx context.Context) (int64, error) {
	raw, ok, err := getState(ctx, s.db, guardRollbackSuppressUntilKey)
	if err != nil || !ok {
		return 0, err
	}
	value, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return 0, nil
	}
	return value, nil
}

func (s *Service) guardDBRollbackEmittedAt(ctx context.Context) (int64, bool, error) {
	raw, ok, err := getState(ctx, s.db, guardDBRollbackEmittedKey)
	if err != nil || !ok {
		return 0, false, err
	}
	value, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return 0, false, nil
	}
	return value, true, nil
}

func (s *Service) noteDBRollbackEmitted(ctx context.Context, nowMs int64) error {
	return setState(ctx, s.db, guardDBRollbackEmittedKey, strconv.FormatInt(nowMs, 10))
}

func loadGuardSeen(ctx context.Context, db *sql.DB) ([]string, error) {
	raw, ok, err := getState(ctx, db, guardSeenKeysKey)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return []string{}, err
	}
	var keys []string
	if err := json.Unmarshal([]byte(raw), &keys); err != nil {
		return []string{}, nil
	}
	return keys, nil
}

func saveGuardSeen(ctx context.Context, db *sql.DB, seen []string) error {
	if seen == nil {
		seen = []string{}
	}
	raw, err := json.Marshal(seen)
	if err != nil {
		return err
	}
	return setState(ctx, db, guardSeenKeysKey, string(raw))
}

func guardSeenHas(seen []string, key string) bool {
	for _, item := range seen {
		if item == key {
			return true
		}
	}
	return false
}

func appendGuardSeen(seen []string, key string) []string {
	if guardSeenHas(seen, key) {
		return seen
	}
	seen = append(seen, key)
	if len(seen) > guardSeenLimit {
		seen = seen[len(seen)-guardSeenLimit:]
	}
	return seen
}

func (s *Service) loadObservedGuardState(ctx context.Context) (*GuardObservedState, error) {
	raw, ok, err := getState(ctx, s.db, guardObservedKey)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return nil, err
	}
	var observed GuardObservedState
	if err := json.Unmarshal([]byte(raw), &observed); err != nil {
		return nil, nil
	}
	if observed.State == "" {
		return nil, nil
	}
	return &observed, nil
}

// buildSignalsView combines in-memory sampling health with the persisted last
// observed guardd state. It never exposes the socket path or raw error text.
func (s *Service) buildSignalsView(ctx context.Context) (SignalsView, error) {
	s.guardMu.RLock()
	runtime := s.guard
	s.guardMu.RUnlock()
	observed, err := s.loadObservedGuardState(ctx)
	if err != nil {
		return SignalsView{}, err
	}
	view := SignalsView{
		GuarddStatusReadable: runtime.readable,
		LastGuardSuccessAt:   nil,
		ObservedState:        observed,
		Sources: []string{
			"changes.status=reverted",
			"audit_log.change.apply_failed",
			"audit_log.change.reverted(result=failure)",
		},
	}
	if runtime.supported != nil {
		value := *runtime.supported
		view.GuarddSupported = &value
	}
	if runtime.lastError != "" {
		value := runtime.lastError
		view.GuarddLastError = &value
	}
	if runtime.lastCheckAt > 0 {
		value := runtime.lastCheckAt
		view.LastGuardCheckAt = &value
	}
	if runtime.lastSuccessAt > 0 {
		value := runtime.lastSuccessAt
		view.LastGuardSuccessAt = &value
	}
	if runtime.readable {
		view.GuarddSource = "guardd_direct"
		view.Sources = append([]string{"guardd.status"}, view.Sources...)
	} else {
		view.GuarddSource = "database_fallback"
	}
	view.Note = guardSignalsNote(runtime)
	return view, nil
}

func guardSignalsNote(runtime guardRuntimeState) string {
	if runtime.readable {
		return "guardd API socket 只读 status 可直接采样；RESCUE_HOLD/ROLLED_BACK/COMMITTED 事件与 changes/audit 信号共存，回滚类 DB 信号在去重窗口内抑制；状态回到 IDLE 不发送虚构的 recovery。"
	}
	if runtime.lastError == "disabled" {
		return "未启用 guardd 只读状态读取（ALERT_GUARD_SOCKET=off）；使用 changes/audit 信号，不推断 guardd 正常或恢复。"
	}
	if runtime.supported != nil && !*runtime.supported {
		return "当前 guardd 拒绝或尚不支持只读 status（旧版或未授权）；已降级使用 changes/audit 信号，不推断 guardd 正常或恢复。"
	}
	if runtime.lastError != "" {
		return "guardd 只读状态当前不可用（" + runtime.lastError + "）；不推断正常或恢复，已降级使用 changes/audit 信号。"
	}
	return "尚未采样 guardd 状态；使用 changes/audit 信号，不推断 guardd 正常或恢复。"
}
