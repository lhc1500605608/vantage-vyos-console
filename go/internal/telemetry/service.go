package telemetry

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	msHour         = int64(3_600_000)
	msDay          = int64(86_400_000)
	maxExportRows  = 20_000
	maxExportPages = 1_000_000
	defaultPage    = 1
	defaultSize    = 20
	maxPageSize    = 100
	ingestWindowMs = int64(1000)
)

var allowedRetention = map[int]bool{7: true, 30: true, 90: true}

var rangeMillis = map[string]int64{
	Range1h:  msHour,
	Range3h:  3 * msHour,
	Range24h: 24 * msHour,
}

func asRange(value string) string {
	if _, ok := rangeMillis[value]; ok {
		return value
	}
	return Range3h
}

const flowColumns = `id, ts, client_id, client_name, src_ip, src_port, dst_ip, dst_port, protocol, domain,
	app, category, upload_bytes, download_bytes, packets, duration_ms, action, risk, risk_reason, rule, country, asn`

// Service implements flow ingestion, storage, querying, insights and export.
type Service struct {
	db  *sql.DB
	cfg Config
	now func() time.Time

	ingestMu          sync.Mutex
	ingestWindowStart int64
	ingestWindowCount int

	lifeMu    sync.Mutex
	collector *NetFlowCollector
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

// New creates a telemetry service. Call Start (or EnsureSchema separately) to
// create tables and launch seeding, simulation, NetFlow and cleanup.
func New(db *sql.DB, cfg Config) *Service {
	return &Service{db: db, cfg: cfg.withDefaults(), now: time.Now}
}

// Config returns the effective configuration with defaults applied.
func (s *Service) Config() Config { return s.cfg }

func (s *Service) nowMs() int64 { return s.now().UnixMilli() }

func nullableString(value sql.NullString) *string {
	if !value.Valid {
		return nil
	}
	v := value.String
	return &v
}

func truncateRunes(value string, limit int) string {
	if limit <= 0 {
		return ""
	}
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit])
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanFlow(scanner rowScanner) (Flow, error) {
	var (
		flow                                        Flow
		clientID, domain, riskReason, rule, country sql.NullString
		asn                                         sql.NullString
	)
	err := scanner.Scan(
		&flow.ID, &flow.Ts, &clientID, &flow.ClientName, &flow.SrcIP, &flow.SrcPort,
		&flow.DstIP, &flow.DstPort, &flow.Protocol, &domain, &flow.App, &flow.Category,
		&flow.UploadBytes, &flow.DownloadBytes, &flow.Packets, &flow.DurationMs,
		&flow.Action, &flow.Risk, &riskReason, &rule, &country, &asn,
	)
	if err != nil {
		return Flow{}, err
	}
	flow.ClientID = nullableString(clientID)
	flow.Domain = nullableString(domain)
	flow.RiskReason = nullableString(riskReason)
	flow.Rule = nullableString(rule)
	flow.Country = nullableString(country)
	flow.ASN = nullableString(asn)
	return flow, nil
}

func (s *Service) getSetting(ctx context.Context, key string) (string, bool, error) {
	var value string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return value, true, nil
}

func (s *Service) getRetentionDays(ctx context.Context) (int, error) {
	raw, ok, err := s.getSetting(ctx, "audit.retentionDays")
	if err != nil {
		return 0, err
	}
	if !ok {
		return 30, nil
	}
	parsed, convErr := strconv.Atoi(strings.TrimSpace(raw))
	if convErr != nil || !allowedRetention[parsed] {
		return 30, nil
	}
	return parsed, nil
}

func (s *Service) getCaptureDomains(ctx context.Context) (bool, error) {
	raw, ok, err := s.getSetting(ctx, "audit.captureDomains")
	if err != nil {
		return false, err
	}
	if !ok {
		return true, nil
	}
	return raw != "false", nil
}

// Settings returns retention, domain-capture and collector status.
func (s *Service) Settings(ctx context.Context) (AuditSettings, error) {
	retention, err := s.getRetentionDays(ctx)
	if err != nil {
		return AuditSettings{}, err
	}
	capture, err := s.getCaptureDomains(ctx)
	if err != nil {
		return AuditSettings{}, err
	}
	status := NetflowStatus{Enabled: s.cfg.NetFlowPort != nil}
	if s.cfg.NetFlowPort != nil {
		port := *s.cfg.NetFlowPort
		status.Port = &port
	}
	return AuditSettings{
		RetentionDays:  retention,
		CaptureDomains: capture,
		Collector: CollectorStatus{
			Netflow:           status,
			HTTPIngestEnabled: s.cfg.IngestToken != "",
		},
	}, nil
}

// UpdateSettings validates and persists a settings patch, then prunes flows
// beyond the new retention window.
func (s *Service) UpdateSettings(ctx context.Context, patch SettingsPatch) (AuditSettings, error) {
	if patch.RetentionDays == nil && patch.CaptureDomains == nil {
		return AuditSettings{}, validationError("没有需要更新的设置。")
	}
	if patch.RetentionDays != nil && !allowedRetention[*patch.RetentionDays] {
		return AuditSettings{}, validationError("日志保留天数仅支持 7、30 或 90 天。")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AuditSettings{}, err
	}
	defer func() { _ = tx.Rollback() }()
	upsert := `INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`
	if patch.RetentionDays != nil {
		if _, err := tx.ExecContext(ctx, upsert, "audit.retentionDays", strconv.Itoa(*patch.RetentionDays)); err != nil {
			return AuditSettings{}, err
		}
	}
	if patch.CaptureDomains != nil {
		value := "false"
		if *patch.CaptureDomains {
			value = "true"
		}
		if _, err := tx.ExecContext(ctx, upsert, "audit.captureDomains", value); err != nil {
			return AuditSettings{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return AuditSettings{}, err
	}
	if _, err := s.Cleanup(ctx); err != nil {
		return AuditSettings{}, err
	}
	return s.Settings(ctx)
}

// Cleanup deletes flows older than the configured retention window.
func (s *Service) Cleanup(ctx context.Context) (int64, error) {
	retention, err := s.getRetentionDays(ctx)
	if err != nil {
		return 0, err
	}
	cutoff := s.nowMs() - int64(retention)*msDay
	result, err := s.db.ExecContext(ctx, `DELETE FROM flows WHERE ts < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// InsertFlows stores normalized flows in one transaction, honoring the
// captureDomains privacy setting and column length/range constraints.
func (s *Service) InsertFlows(ctx context.Context, flows []FlowInsert) (int, error) {
	if len(flows) == 0 {
		return 0, nil
	}
	captureDomains, err := s.getCaptureDomains(ctx)
	if err != nil {
		return 0, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO flows(ts, client_id, client_name, src_ip, src_port, dst_ip, dst_port, protocol, domain, app, category,
		upload_bytes, download_bytes, packets, duration_ms, action, risk, risk_reason, rule, country, asn)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	inserted := 0
	for _, flow := range flows {
		domain := flow.Domain
		riskReason := flow.RiskReason
		if !captureDomains {
			if domain != nil && *domain != "" && riskReason != nil {
				replaced := strings.ReplaceAll(*riskReason, *domain, "[域名已隐藏]")
				riskReason = &replaced
			}
			domain = nil
		}
		if _, err := stmt.ExecContext(ctx,
			flow.Ts,
			flow.ClientID,
			truncateRunes(flow.ClientName, 120),
			flow.SrcIP,
			flow.SrcPort,
			flow.DstIP,
			flow.DstPort,
			flow.Protocol,
			domain,
			truncateRunes(flow.App, 80),
			truncateRunes(flow.Category, 40),
			maxInt64(0, flow.UploadBytes),
			maxInt64(0, flow.DownloadBytes),
			maxInt64(0, flow.Packets),
			maxInt64(0, flow.DurationMs),
			flow.Action,
			flow.Risk,
			riskReason,
			flow.Rule,
			flow.Country,
			flow.ASN,
		); err != nil {
			return 0, err
		}
		inserted++
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return inserted, nil
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func buildWhere(query FlowQuery, now int64) (string, []any) {
	rangeKey := asRange(query.Range)
	conditions := []string{"ts >= ?"}
	params := []any{now - rangeMillis[rangeKey]}
	q := truncateRunes(strings.TrimSpace(query.Q), 100)
	if q != "" {
		needle := strings.ToLower(q)
		columns := []string{
			"client_name", "src_ip", "dst_ip", "IFNULL(domain, '')", "app", "category",
			"IFNULL(risk_reason, '')", "IFNULL(rule, '')",
		}
		parts := make([]string, 0, len(columns))
		for _, column := range columns {
			parts = append(parts, "instr(lower("+column+"), ?) > 0")
			params = append(params, needle)
		}
		conditions = append(conditions, "("+strings.Join(parts, " OR ")+")")
	}
	if query.Category != "" {
		conditions = append(conditions, "category = ?")
		params = append(params, query.Category)
	}
	if query.Risk != "" {
		if query.Risk == "high" {
			conditions = append(conditions, "risk IN ('high', 'critical')")
		} else {
			conditions = append(conditions, "risk = ?")
			params = append(params, query.Risk)
		}
	}
	if query.Action != "" {
		conditions = append(conditions, "action = ?")
		params = append(params, query.Action)
	}
	if query.ClientID != "" {
		conditions = append(conditions, "client_id = ?")
		params = append(params, query.ClientID)
	}
	return strings.Join(conditions, " AND "), params
}

// QueryFlows returns a filtered, paginated list ordered newest first.
func (s *Service) QueryFlows(ctx context.Context, query FlowQuery) (FlowPage, error) {
	clause, params := buildWhere(query, s.nowMs())
	var total int64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) AS n FROM flows WHERE `+clause, params...).Scan(&total); err != nil {
		return FlowPage{}, err
	}
	page := query.Page
	if page < 1 {
		page = defaultPage
	}
	pageSize := query.PageSize
	if pageSize < 1 {
		pageSize = defaultSize
	}
	if pageSize > maxPageSize {
		pageSize = maxPageSize
	}
	args := append(append([]any{}, params...), pageSize, (page-1)*pageSize)
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+flowColumns+` FROM flows WHERE `+clause+` ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return FlowPage{}, err
	}
	defer rows.Close()
	items := make([]Flow, 0, pageSize)
	for rows.Next() {
		flow, err := scanFlow(rows)
		if err != nil {
			return FlowPage{}, err
		}
		items = append(items, flow)
	}
	if err := rows.Err(); err != nil {
		return FlowPage{}, err
	}
	totalPages := int((total + int64(pageSize) - 1) / int64(pageSize))
	return FlowPage{Items: items, Total: int(total), Page: page, PageSize: pageSize, TotalPages: totalPages}, nil
}

// GetFlow returns one flow or nil when it does not exist.
func (s *Service) GetFlow(ctx context.Context, id int64) (*Flow, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+flowColumns+` FROM flows WHERE id = ?`, id)
	flow, err := scanFlow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &flow, nil
}

// Insights aggregates totals, categories, apps, domains and clients in a range.
func (s *Service) Insights(ctx context.Context, rangeInput string) (FlowInsights, error) {
	rangeKey := asRange(rangeInput)
	cutoff := s.nowMs() - rangeMillis[rangeKey]
	insights := FlowInsights{
		Range:      rangeKey,
		Categories: make([]CategoryInsight, 0),
		Apps:       make([]AppInsight, 0),
		TopDomains: make([]DomainInsight, 0),
		TopClients: make([]ClientInsight, 0),
	}
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) AS sessions,
		        COALESCE(SUM(upload_bytes), 0) AS bytes_up,
		        COALESCE(SUM(download_bytes), 0) AS bytes_down,
		        COALESCE(SUM(CASE WHEN action != 'allow' THEN 1 ELSE 0 END), 0) AS blocked,
		        COALESCE(SUM(CASE WHEN risk IN ('high', 'critical') THEN 1 ELSE 0 END), 0) AS high_risk
		 FROM flows WHERE ts >= ?`, cutoff).Scan(
		&insights.Totals.Sessions, &insights.Totals.BytesUp, &insights.Totals.BytesDown,
		&insights.Totals.Blocked, &insights.Totals.HighRisk)
	if err != nil {
		return FlowInsights{}, err
	}

	rows, err := s.db.QueryContext(ctx,
		`SELECT category AS name, SUM(upload_bytes + download_bytes) AS bytes, COUNT(*) AS sessions
		 FROM flows WHERE ts >= ? GROUP BY category ORDER BY bytes DESC`, cutoff)
	if err != nil {
		return FlowInsights{}, err
	}
	for rows.Next() {
		var item CategoryInsight
		if err := rows.Scan(&item.Name, &item.Bytes, &item.Sessions); err != nil {
			rows.Close()
			return FlowInsights{}, err
		}
		insights.Categories = append(insights.Categories, item)
	}
	if err := closeRows(rows); err != nil {
		return FlowInsights{}, err
	}

	rows, err = s.db.QueryContext(ctx,
		`SELECT app AS name, category, SUM(upload_bytes + download_bytes) AS bytes, COUNT(*) AS sessions
		 FROM flows WHERE ts >= ? GROUP BY app, category ORDER BY bytes DESC LIMIT 8`, cutoff)
	if err != nil {
		return FlowInsights{}, err
	}
	for rows.Next() {
		var item AppInsight
		if err := rows.Scan(&item.Name, &item.Category, &item.Bytes, &item.Sessions); err != nil {
			rows.Close()
			return FlowInsights{}, err
		}
		insights.Apps = append(insights.Apps, item)
	}
	if err := closeRows(rows); err != nil {
		return FlowInsights{}, err
	}

	rows, err = s.db.QueryContext(ctx,
		`SELECT domain, category, SUM(upload_bytes + download_bytes) AS bytes, COUNT(*) AS sessions
		 FROM flows WHERE ts >= ? AND domain IS NOT NULL AND domain != ''
		 GROUP BY domain, category ORDER BY bytes DESC LIMIT 8`, cutoff)
	if err != nil {
		return FlowInsights{}, err
	}
	for rows.Next() {
		var item DomainInsight
		if err := rows.Scan(&item.Domain, &item.Category, &item.Bytes, &item.Sessions); err != nil {
			rows.Close()
			return FlowInsights{}, err
		}
		insights.TopDomains = append(insights.TopDomains, item)
	}
	if err := closeRows(rows); err != nil {
		return FlowInsights{}, err
	}

	rows, err = s.db.QueryContext(ctx,
		`SELECT client_id, client_name AS name, src_ip AS ip, SUM(upload_bytes) AS bytes_up,
		        SUM(download_bytes) AS bytes_down, COUNT(*) AS sessions
		 FROM flows WHERE ts >= ? GROUP BY client_id, client_name, src_ip
		 ORDER BY (bytes_up + bytes_down) DESC LIMIT 6`, cutoff)
	if err != nil {
		return FlowInsights{}, err
	}
	for rows.Next() {
		var (
			item     ClientInsight
			clientID sql.NullString
		)
		if err := rows.Scan(&clientID, &item.Name, &item.IP, &item.BytesUp, &item.BytesDown, &item.Sessions); err != nil {
			rows.Close()
			return FlowInsights{}, err
		}
		item.ClientID = nullableString(clientID)
		insights.TopClients = append(insights.TopClients, item)
	}
	if err := closeRows(rows); err != nil {
		return FlowInsights{}, err
	}
	return insights, nil
}

func closeRows(rows *sql.Rows) error {
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	return rows.Close()
}

// ExportCSV renders up to 20,000 matching flows as BOM-prefixed CRLF CSV.
func (s *Service) ExportCSV(ctx context.Context, query FlowQuery) (ExportResult, error) {
	clause, params := buildWhere(query, s.nowMs())
	var total int64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) AS n FROM flows WHERE `+clause, params...).Scan(&total); err != nil {
		return ExportResult{}, err
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+flowColumns+` FROM flows WHERE `+clause+` ORDER BY ts DESC, id DESC LIMIT ?`,
		append(append([]any{}, params...), maxExportRows)...)
	if err != nil {
		return ExportResult{}, err
	}
	defer rows.Close()
	flows := make([]Flow, 0, minInt64(total, maxExportRows))
	for rows.Next() {
		flow, err := scanFlow(rows)
		if err != nil {
			return ExportResult{}, err
		}
		flows = append(flows, flow)
	}
	if err := rows.Err(); err != nil {
		return ExportResult{}, err
	}
	return ExportResult{
		CSV:       renderCSV(flows),
		Count:     len(flows),
		Truncated: total > int64(len(flows)),
	}, nil
}

func minInt64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

// CountFlows returns the total number of stored flows.
func (s *Service) CountFlows(ctx context.Context) (int64, error) {
	var count int64
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) AS n FROM flows`).Scan(&count)
	return count, err
}

func round2(value float64) float64 {
	return math.Round(value*100) / 100
}

// TrafficSeries buckets flows into Mbps throughput points for 1h (30 buckets)
// or 24h (24 buckets, the default), plus the current 60-second rate.
func (s *Service) TrafficSeries(ctx context.Context, rangeInput string) (TrafficSeries, error) {
	now := s.nowMs()
	rangeMs := int64(24 * msHour)
	buckets := 24
	if rangeInput == Range1h {
		rangeMs = msHour
		buckets = 30
	}
	width := rangeMs / int64(buckets)
	start := now - rangeMs
	result := TrafficSeries{Series: make([]TrafficPoint, 0, buckets)}

	rows, err := s.db.QueryContext(ctx,
		`SELECT CAST((ts - ?) / ? AS INTEGER) AS bucket, SUM(upload_bytes) AS up, SUM(download_bytes) AS down
		 FROM flows WHERE ts >= ? GROUP BY bucket`, start, width, start)
	if err != nil {
		return TrafficSeries{}, err
	}
	type bucketValues struct{ up, down int64 }
	byBucket := make(map[int64]bucketValues, buckets)
	for rows.Next() {
		var bucket, up, down int64
		if err := rows.Scan(&bucket, &up, &down); err != nil {
			rows.Close()
			return TrafficSeries{}, err
		}
		byBucket[bucket] = bucketValues{up: up, down: down}
	}
	if err := closeRows(rows); err != nil {
		return TrafficSeries{}, err
	}
	seconds := float64(width) / 1000
	for i := 0; i < buckets; i++ {
		values := byBucket[int64(i)]
		result.Series = append(result.Series, TrafficPoint{
			T:    start + int64(math.Round((float64(i)+0.5)*float64(width))),
			Down: round2(float64(values.down) * 8 / seconds / 1_000_000),
			Up:   round2(float64(values.up) * 8 / seconds / 1_000_000),
		})
	}
	var recentUp, recentDown int64
	if err := s.db.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(upload_bytes), 0) AS up, COALESCE(SUM(download_bytes), 0) AS down
		 FROM flows WHERE ts >= ?`, now-60_000).Scan(&recentUp, &recentDown); err != nil {
		return TrafficSeries{}, err
	}
	result.Down = round2(float64(recentDown) * 8 / 60 / 1_000_000)
	result.Up = round2(float64(recentUp) * 8 / 60 / 1_000_000)
	return result, nil
}

// RecentActivity counts distinct active clients (15m) and sessions (5m).
func (s *Service) RecentActivity(ctx context.Context) (RecentActivity, error) {
	now := s.nowMs()
	var activity RecentActivity
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(DISTINCT src_ip) AS n FROM flows WHERE ts >= ?`, now-15*60_000).Scan(&activity.ActiveClients); err != nil {
		return RecentActivity{}, err
	}
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) AS n FROM flows WHERE ts >= ?`, now-5*60_000).Scan(&activity.ActiveSessions); err != nil {
		return RecentActivity{}, err
	}
	return activity, nil
}

// checkIngest reserves n records from the per-second ingestion quota.
func (s *Service) checkIngest(n int) (bool, int) {
	now := s.nowMs()
	s.ingestMu.Lock()
	defer s.ingestMu.Unlock()
	if now-s.ingestWindowStart >= ingestWindowMs {
		s.ingestWindowStart = now
		s.ingestWindowCount = 0
	}
	if s.ingestWindowCount+n > s.cfg.IngestMaxRecordsPerSecond {
		retryAfter := int(math.Ceil(float64(s.ingestWindowStart+ingestWindowMs-now) / 1000))
		if retryAfter < 1 {
			retryAfter = 1
		}
		return false, retryAfter
	}
	s.ingestWindowCount += n
	return true, 0
}

func (s *Service) refundIngest(n int) {
	s.ingestMu.Lock()
	defer s.ingestMu.Unlock()
	s.ingestWindowCount -= n
	if s.ingestWindowCount < 0 {
		s.ingestWindowCount = 0
	}
}

// Start creates missing tables, seeds demo flows, launches the demo simulator,
// starts the NetFlow v5 collector when configured, and runs retention cleanup.
// Background work stops when ctx is cancelled or Close is called.
func (s *Service) Start(ctx context.Context) error {
	if s.db == nil {
		return errors.New("telemetry: nil database")
	}
	if err := EnsureSchema(ctx, s.db); err != nil {
		return fmt.Errorf("telemetry: ensure schema: %w", err)
	}
	if s.cfg.IsDemo() && s.cfg.DemoSeedFlows {
		var recent int64
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM flows WHERE ts >= ?`, s.nowMs()-msHour).Scan(&recent); err != nil {
			return fmt.Errorf("telemetry: check seed: %w", err)
		}
		if recent == 0 {
			if _, err := s.InsertFlows(ctx, GenerateSeedFlows(DemoClients(), s.nowMs(), s.cfg.SeedFlowCount)); err != nil {
				return fmt.Errorf("telemetry: seed flows: %w", err)
			}
		}
	}

	runCtx, cancel := context.WithCancel(ctx)
	s.lifeMu.Lock()
	s.cancel = cancel
	s.lifeMu.Unlock()

	if s.cfg.NetFlowPort != nil {
		collector, err := StartNetFlowCollector(NetFlowCollectorOptions{
			Host:           s.cfg.NetFlowHost,
			Port:           *s.cfg.NetFlowPort,
			AllowedSources: s.cfg.NetFlowAllowedSources,
			OnRecords: func(flows []FlowInsert) {
				insertCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_, _ = s.InsertFlows(insertCtx, flows)
			},
		})
		if err != nil {
			cancel()
			return fmt.Errorf("telemetry: netflow collector: %w", err)
		}
		s.lifeMu.Lock()
		s.collector = collector
		s.lifeMu.Unlock()
	}

	demo := s.cfg.IsDemo() && s.cfg.DemoSimulation
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		var demoTicker, cleanupTicker *time.Ticker
		var demoCh, cleanupCh <-chan time.Time
		if demo {
			demoTicker = time.NewTicker(3500 * time.Millisecond)
			demoCh = demoTicker.C
			defer demoTicker.Stop()
		}
		cleanupTicker = time.NewTicker(6 * time.Hour)
		cleanupCh = cleanupTicker.C
		defer cleanupTicker.Stop()
		clients := DemoClients()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-demoCh:
				now := s.nowMs()
				count := 1 + rand.IntN(2)
				flows := make([]FlowInsert, 0, count)
				for i := 0; i < count; i++ {
					flows = append(flows, GenerateLiveFlow(clients, now, rand.Float64))
				}
				insertCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_, _ = s.InsertFlows(insertCtx, flows)
				cancel()
			case <-cleanupCh:
				cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				_, _ = s.Cleanup(cleanupCtx)
				cancel()
			}
		}
	}()
	return nil
}

// Close stops the simulator, cleanup loop and NetFlow collector.
func (s *Service) Close() error {
	s.lifeMu.Lock()
	cancel := s.cancel
	collector := s.collector
	s.cancel = nil
	s.collector = nil
	s.lifeMu.Unlock()
	if cancel != nil {
		cancel()
	}
	var err error
	if collector != nil {
		err = collector.Close()
	}
	s.wg.Wait()
	return err
}
