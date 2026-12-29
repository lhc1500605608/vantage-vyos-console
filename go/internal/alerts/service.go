package alerts

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vantage/internal/config"
	"vantage/internal/hostfacts"
)

const (
	recentDeliveryLimit  = 50
	maxDeliveriesPerPass = 25
)

// ErrNotConfigured is returned by SendTest when ALERT_WEBHOOK_URL is empty.
var ErrNotConfigured = errors.New("alerts: webhook not configured")

// Options injects the clock, host facts provider and identity for tests.
type Options struct {
	Now      func() time.Time
	Health   func(context.Context) hostfacts.Health
	Hostname string
	Instance string
	// GuardStatus injects the read-only guardd status sampler. When nil the
	// service uses cfg.GuardSocket (disabled when empty).
	GuardStatus func(context.Context) (*GuardStatus, error)
}

// Service owns the persistent alert queue, condition state and webhook client.
// CheckNow, ProcessDue and SendTest serialize on opMu; Status only reads.
type Service struct {
	cfg      config.AlertsConfig
	db       *sql.DB
	client   *http.Client
	now      func() time.Time
	hostname string
	instance string
	health   func(context.Context) hostfacts.Health

	guardStatus func(context.Context) (*GuardStatus, error)
	guardMu     sync.RWMutex
	guard       guardRuntimeState

	opMu          sync.Mutex
	lastCheckAt   atomic.Int64
	workerRunning atomic.Bool
}

// NewService validates configuration, creates the alerts_* tables and returns
// a service. The worker is started separately by NewModule/Register.
func NewService(cfg config.AlertsConfig, db *sql.DB, opts Options) (*Service, error) {
	if db == nil {
		return nil, errors.New("alerts: nil database")
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("alerts: invalid configuration: %w", err)
	}
	if err := ensureSchema(db); err != nil {
		return nil, err
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	hostname := strings.TrimSpace(opts.Hostname)
	if hostname == "" {
		hostname, _ = os.Hostname()
	}
	if hostname == "" {
		hostname = "unknown"
	}
	instance := strings.TrimSpace(opts.Instance)
	if instance == "" {
		instance = strings.TrimSpace(cfg.Instance)
	}
	if instance == "" {
		instance = hostname
	}
	healthFn := opts.Health
	if healthFn == nil {
		collector := hostfacts.New(hostfacts.Options{})
		healthFn = collector.Health
	}
	guardFn := opts.GuardStatus
	guardDisabled := false
	if guardFn == nil {
		if strings.TrimSpace(cfg.GuardSocket) == "" {
			guardFn = func(context.Context) (*GuardStatus, error) { return nil, ErrGuardDisabled }
			guardDisabled = true
		} else {
			guardFn = newSocketGuardStatusClient(cfg.GuardSocket).Status
		}
	}
	s := &Service{
		cfg:         cfg,
		db:          db,
		client:      newHTTPClient(cfg),
		now:         now,
		hostname:    hostname,
		instance:    instance,
		health:      healthFn,
		guardStatus: guardFn,
	}
	if guardDisabled {
		supported := false
		s.guard.supported = &supported
		s.guard.lastError = "disabled"
	}
	return s, nil
}

// Configured reports whether an outbound webhook URL is configured.
func (s *Service) Configured() bool { return s != nil && s.cfg.Configured() }

// ── Views ──────────────────────────────────────────────────────────────────

type ChannelView struct {
	Type     string `json:"type"`
	Scheme   string `json:"scheme"`
	Host     string `json:"host"`
	URL      string `json:"url"`
	Signing  bool   `json:"signing"`
	HasQuery bool   `json:"hasQuery"`
}

type ThresholdsView struct {
	MemoryPercent float64 `json:"memoryPercent"`
	DiskPercent   float64 `json:"diskPercent"`
	TemperatureC  float64 `json:"temperatureC"`
}

type RetryPolicyView struct {
	BaseSeconds int `json:"baseSeconds"`
	MaxSeconds  int `json:"maxSeconds"`
	MaxAttempts int `json:"maxAttempts"`
}

type QueueView struct {
	Pending int `json:"pending"`
	Failed  int `json:"failed"`
}

type ActiveConditionView struct {
	Key            string  `json:"key"`
	Severity       string  `json:"severity"`
	Title          string  `json:"title"`
	Message        string  `json:"message"`
	ActiveSince    *int64  `json:"activeSince"`
	LastNotifiedAt *int64  `json:"lastNotifiedAt"`
	LastEventID    *string `json:"lastEventId"`
	Notified       bool    `json:"notified"`
}

type DeliveryView struct {
	EventID       string  `json:"eventId"`
	Event         string  `json:"event"`
	Severity      string  `json:"severity"`
	Title         string  `json:"title"`
	Message       string  `json:"message"`
	Status        string  `json:"status"`
	Attempts      int     `json:"attempts"`
	LastError     *string `json:"lastError"`
	HTTPStatus    *int    `json:"httpStatus"`
	CreatedAt     int64   `json:"createdAt"`
	AttemptedAt   *int64  `json:"attemptedAt"`
	DeliveredAt   *int64  `json:"deliveredAt"`
	NextAttemptAt *int64  `json:"nextAttemptAt"`
}

// SignalsView reports which read-only sources feed change/rollback alerts and
// the last guardd status sampling result. guarddStatusReadable is true only
// when the most recent sample succeeded; guarddSupported records protocol
// support (nil = not yet known, false = old guardd/disabled); guarddLastError is
// a sanitized category (never a socket path or raw response). observedState is
// the last successfully observed transaction status persisted across restarts.
type SignalsView struct {
	GuarddStatusReadable bool                `json:"guarddStatusReadable"`
	GuarddSupported      *bool               `json:"guarddSupported"`
	GuarddLastError      *string             `json:"guarddLastError"`
	GuarddSource         string              `json:"guarddSource"`
	LastGuardCheckAt     *int64              `json:"lastGuardCheckAt"`
	LastGuardSuccessAt   *int64              `json:"lastGuardSuccessAt"`
	ObservedState        *GuardObservedState `json:"observedState"`
	Sources              []string            `json:"sources"`
	Note                 string              `json:"note"`
}

type StatusView struct {
	Enabled          bool                  `json:"enabled"`
	Configured       bool                  `json:"configured"`
	Channel          ChannelView           `json:"channel"`
	MinSeverity      string                `json:"minSeverity"`
	Thresholds       ThresholdsView        `json:"thresholds"`
	CooldownSeconds  int                   `json:"cooldownSeconds"`
	TimeoutMs        int                   `json:"timeoutMs"`
	IntervalSeconds  int                   `json:"intervalSeconds"`
	Retry            RetryPolicyView       `json:"retry"`
	Instance         string                `json:"instance"`
	Hostname         string                `json:"hostname"`
	ActiveConditions []ActiveConditionView `json:"activeConditions"`
	RecentDeliveries []DeliveryView        `json:"recentDeliveries"`
	Queue            QueueView             `json:"queue"`
	LastCheckAt      *int64                `json:"lastCheckAt"`
	WorkerRunning    bool                  `json:"workerRunning"`
	Signals          SignalsView           `json:"signals"`
}

// TestResult is the response of POST /api/alerts/test.
type TestResult struct {
	OK         bool    `json:"ok"`
	Delivered  bool    `json:"delivered"`
	EventID    string  `json:"eventId"`
	Event      string  `json:"event"`
	Severity   string  `json:"severity"`
	Status     string  `json:"status"`
	Attempts   int     `json:"attempts"`
	LastError  *string `json:"lastError"`
	HTTPStatus *int    `json:"httpStatus"`
	CreatedAt  int64   `json:"createdAt"`
}

func (s *Service) channelView() ChannelView {
	view := ChannelView{Type: "webhook", Signing: strings.TrimSpace(s.cfg.WebhookSecret) != ""}
	raw := strings.TrimSpace(s.cfg.WebhookURL)
	if raw == "" {
		return view
	}
	view.URL = redactWebhookURL(raw)
	if parsed, err := url.Parse(raw); err == nil {
		view.Scheme = strings.ToLower(parsed.Scheme)
		view.Host = parsed.Host
		view.HasQuery = parsed.RawQuery != ""
	}
	return view
}

// Status returns the admin status view. It never includes the webhook secret,
// the full webhook URL or URL query/path credentials.
func (s *Service) Status(ctx context.Context) (*StatusView, error) {
	if s == nil {
		return nil, errors.New("alerts: nil service")
	}
	view := &StatusView{
		Enabled:          s.cfg.Configured(),
		Configured:       s.cfg.Configured(),
		Channel:          s.channelView(),
		MinSeverity:      s.cfg.MinSeverity,
		Thresholds:       ThresholdsView{MemoryPercent: s.cfg.MemoryPercent, DiskPercent: s.cfg.DiskPercent, TemperatureC: s.cfg.TemperatureC},
		CooldownSeconds:  s.cfg.CooldownSeconds,
		TimeoutMs:        s.cfg.TimeoutMs,
		IntervalSeconds:  s.cfg.IntervalSeconds,
		Retry:            RetryPolicyView{BaseSeconds: s.cfg.RetryBaseSeconds, MaxSeconds: s.cfg.RetryMaxSeconds, MaxAttempts: s.cfg.MaxAttempts},
		Instance:         s.instance,
		Hostname:         s.hostname,
		ActiveConditions: []ActiveConditionView{},
		RecentDeliveries: []DeliveryView{},
	}
	signals, err := s.buildSignalsView(ctx)
	if err != nil {
		return nil, err
	}
	view.Signals = signals
	if at := s.lastCheckAt.Load(); at > 0 {
		view.LastCheckAt = &at
	}
	view.WorkerRunning = s.workerRunning.Load()

	conditionRows, err := s.db.QueryContext(ctx, `SELECT condition_key, severity, title, message, active_since, last_notified_at, last_event_id, notified
		FROM alerts_conditions WHERE active = 1 ORDER BY condition_key`)
	if err != nil {
		return nil, err
	}
	for conditionRows.Next() {
		var item ActiveConditionView
		var activeSince, lastNotified sql.NullInt64
		var lastEvent sql.NullString
		var notified int
		if err := conditionRows.Scan(&item.Key, &item.Severity, &item.Title, &item.Message, &activeSince, &lastNotified, &lastEvent, &notified); err != nil {
			conditionRows.Close()
			return nil, err
		}
		item.ActiveSince = nullInt64Ptr(activeSince)
		item.LastNotifiedAt = nullInt64Ptr(lastNotified)
		item.LastEventID = nullStringPtr(lastEvent)
		item.Notified = notified != 0
		view.ActiveConditions = append(view.ActiveConditions, item)
	}
	if err := conditionRows.Err(); err != nil {
		conditionRows.Close()
		return nil, err
	}
	conditionRows.Close()

	deliveryRows, err := s.db.QueryContext(ctx, `SELECT event_id, event, severity, title, message, status, attempts, last_error, http_status,
		created_at, attempted_at, delivered_at, next_attempt_at
		FROM alerts_deliveries ORDER BY created_at DESC, event_id DESC LIMIT ?`, recentDeliveryLimit)
	if err != nil {
		return nil, err
	}
	for deliveryRows.Next() {
		item, err := scanDeliveryView(deliveryRows)
		if err != nil {
			deliveryRows.Close()
			return nil, err
		}
		view.RecentDeliveries = append(view.RecentDeliveries, *item)
	}
	if err := deliveryRows.Err(); err != nil {
		deliveryRows.Close()
		return nil, err
	}
	deliveryRows.Close()

	if err := s.db.QueryRowContext(ctx, `SELECT
		COALESCE(SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END), 0)
		FROM alerts_deliveries`).Scan(&view.Queue.Pending, &view.Queue.Failed); err != nil {
		return nil, err
	}
	return view, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanDeliveryView(row rowScanner) (*DeliveryView, error) {
	var item DeliveryView
	var lastError sql.NullString
	var httpStatus, attemptedAt, deliveredAt, nextAttemptAt sql.NullInt64
	if err := row.Scan(&item.EventID, &item.Event, &item.Severity, &item.Title, &item.Message, &item.Status, &item.Attempts,
		&lastError, &httpStatus, &item.CreatedAt, &attemptedAt, &deliveredAt, &nextAttemptAt); err != nil {
		return nil, err
	}
	item.LastError = nullStringPtr(lastError)
	item.HTTPStatus = nullIntPtr(httpStatus)
	item.AttemptedAt = nullInt64Ptr(attemptedAt)
	item.DeliveredAt = nullInt64Ptr(deliveredAt)
	item.NextAttemptAt = nullInt64Ptr(nextAttemptAt)
	return &item, nil
}

func nullStringPtr(value sql.NullString) *string {
	if !value.Valid {
		return nil
	}
	v := value.String
	return &v
}

func nullInt64Ptr(value sql.NullInt64) *int64 {
	if !value.Valid {
		return nil
	}
	v := value.Int64
	return &v
}

func nullIntPtr(value sql.NullInt64) *int {
	if !value.Valid {
		return nil
	}
	v := int(value.Int64)
	return &v
}

func nullableIntPtr(value *int) any {
	if value == nil {
		return nil
	}
	return *value
}

func nullableStringPtr(value *string) any {
	if value == nil {
		return nil
	}
	return *value
}

// ── Event creation and queueing ─────────────────────────────────────────────

func (s *Service) buildEvent(now time.Time, id, eventType, severity, title, message string, metadata map[string]any) StoredEvent {
	if metadata == nil {
		metadata = map[string]any{}
	}
	return StoredEvent{
		ID: id, Event: eventType, Severity: severity, Title: title, Message: message,
		Instance: s.instance, Hostname: s.hostname, Timestamp: now.UnixMilli(), Metadata: metadata,
	}
}

// enqueueLocked persists a pending delivery unless the channel is disabled, the
// event is below the minimum severity (and not forced) or the event id was
// already recorded. Event ids are the dedupe key that prevents repeated polls
// from creating duplicate deliveries.
func (s *Service) enqueueLocked(ctx context.Context, ev StoredEvent, force bool) (bool, error) {
	if !s.cfg.Configured() {
		return false, nil
	}
	if !force && !severityAtLeast(ev.Severity, s.cfg.MinSeverity) {
		return false, nil
	}
	if ev.Metadata == nil {
		ev.Metadata = map[string]any{}
	}
	payload, err := json.Marshal(ev)
	if err != nil {
		return false, err
	}
	if len(payload) > maxWebhookRequestBytes {
		return false, fmt.Errorf("alerts: event payload too large")
	}
	res, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO alerts_deliveries(
		event_id, event, severity, title, message, payload_json, status, attempts, created_at, next_attempt_at
	) VALUES(?, ?, ?, ?, ?, ?, 'pending', 0, ?, ?)`,
		ev.ID, ev.Event, ev.Severity, ev.Title, ev.Message, string(payload), ev.Timestamp, ev.Timestamp)
	if err != nil {
		return false, err
	}
	affected, _ := res.RowsAffected()
	return affected > 0, nil
}

type deliveryRow struct {
	EventID     string
	Event       string
	Severity    string
	Title       string
	Message     string
	PayloadJSON string
	Status      string
	Attempts    int
	LastError   sql.NullString
	HTTPStatus  sql.NullInt64
	CreatedAt   int64
	AttemptedAt sql.NullInt64
	DeliveredAt sql.NullInt64
	NextAttempt sql.NullInt64
}

func loadDeliveryRow(ctx context.Context, db *sql.DB, eventID string) (*deliveryRow, error) {
	row := &deliveryRow{}
	err := db.QueryRowContext(ctx, `SELECT event_id, event, severity, title, message, payload_json, status, attempts,
		last_error, http_status, created_at, attempted_at, delivered_at, next_attempt_at
		FROM alerts_deliveries WHERE event_id = ?`, eventID).Scan(
		&row.EventID, &row.Event, &row.Severity, &row.Title, &row.Message, &row.PayloadJSON, &row.Status, &row.Attempts,
		&row.LastError, &row.HTTPStatus, &row.CreatedAt, &row.AttemptedAt, &row.DeliveredAt, &row.NextAttempt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return row, nil
}

// deliverEventLocked performs one delivery attempt for a pending event and
// records the outcome (delivered, failed-permanent or pending with backoff).
func (s *Service) deliverEventLocked(ctx context.Context, eventID string) error {
	row, err := loadDeliveryRow(ctx, s.db, eventID)
	if err != nil {
		return err
	}
	if row == nil || row.Status != StatusPending {
		return nil
	}
	outcome := s.postWebhook(ctx, eventID, []byte(row.PayloadJSON))
	nowMs := s.now().UnixMilli()
	attempts := row.Attempts + 1
	if outcome.success {
		_, err := s.db.ExecContext(ctx, `UPDATE alerts_deliveries SET status = ?, attempts = ?, last_error = NULL, http_status = ?,
			attempted_at = ?, delivered_at = ?, next_attempt_at = NULL WHERE event_id = ? AND status = 'pending'`,
			StatusDelivered, attempts, nullableIntPtr(outcome.httpStatus), nowMs, nowMs, eventID)
		return err
	}
	errText := outcome.errText
	if errText == "" {
		errText = "delivery failed"
	}
	if outcome.permanent || attempts >= s.cfg.MaxAttempts {
		_, err := s.db.ExecContext(ctx, `UPDATE alerts_deliveries SET status = ?, attempts = ?, last_error = ?, http_status = ?,
			attempted_at = ?, next_attempt_at = NULL WHERE event_id = ? AND status = 'pending'`,
			StatusFailed, attempts, errText, nullableIntPtr(outcome.httpStatus), nowMs, eventID)
		return err
	}
	delay := s.backoffDelay(attempts, outcome.retryAfter)
	nextAttempt := nowMs + delay.Milliseconds()
	_, err = s.db.ExecContext(ctx, `UPDATE alerts_deliveries SET status = 'pending', attempts = ?, last_error = ?, http_status = ?,
		attempted_at = ?, next_attempt_at = ? WHERE event_id = ? AND status = 'pending'`,
		attempts, errText, nullableIntPtr(outcome.httpStatus), nowMs, nextAttempt, eventID)
	return err
}

// ProcessDue attempts every pending delivery whose next_attempt_at has passed.
// It is safe to call from the worker and from tests; attempts are serialized.
func (s *Service) ProcessDue(ctx context.Context) (int, error) {
	if s == nil || !s.cfg.Configured() {
		return 0, nil
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	return s.processDueLocked(ctx, maxDeliveriesPerPass)
}

func (s *Service) processDueLocked(ctx context.Context, limit int) (int, error) {
	nowMs := s.now().UnixMilli()
	rows, err := s.db.QueryContext(ctx, `SELECT event_id FROM alerts_deliveries
		WHERE status = 'pending' AND next_attempt_at IS NOT NULL AND next_attempt_at <= ?
		ORDER BY created_at, event_id LIMIT ?`, nowMs, limit)
	if err != nil {
		return 0, err
	}
	ids := make([]string, 0, limit)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()

	processed := 0
	for _, id := range ids {
		if ctx.Err() != nil {
			break
		}
		if err := s.deliverEventLocked(ctx, id); err != nil {
			return processed, err
		}
		processed++
	}
	return processed, nil
}

// SendTest enqueues a test event (bypassing minimum severity) and attempts its
// delivery synchronously so the admin API can report the concrete outcome.
func (s *Service) SendTest(ctx context.Context) (*TestResult, error) {
	if s == nil || !s.cfg.Configured() {
		return nil, ErrNotConfigured
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	now := s.now()
	id := fmt.Sprintf("test-%d-%s", now.UnixMilli(), randomToken(4))
	event := s.buildEvent(now, id, "test", SeverityInfo, "Vantage 测试告警",
		"这是一条来自 Vantage 的测试告警，用于验证 Webhook 通道、JSON 负载与签名配置。",
		map[string]any{"source": "api", "action": "alerts.test"})
	if _, err := s.enqueueLocked(ctx, event, true); err != nil {
		return nil, err
	}
	if err := s.deliverEventLocked(ctx, id); err != nil {
		return nil, err
	}
	row, err := loadDeliveryRow(ctx, s.db, id)
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, errors.New("alerts: test event disappeared")
	}
	delivered := row.Status == StatusDelivered
	return &TestResult{
		OK: delivered, Delivered: delivered, EventID: row.EventID, Event: row.Event, Severity: row.Severity,
		Status: row.Status, Attempts: row.Attempts, LastError: nullStringPtr(row.LastError),
		HTTPStatus: nullIntPtr(row.HTTPStatus), CreatedAt: row.CreatedAt,
	}, nil
}
