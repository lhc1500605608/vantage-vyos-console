package clienthistory

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"sort"
	"strings"
	"time"
)

var (
	ErrInvalidRange    = errors.New("clienthistory: invalid range")
	ErrInvalidClientID = errors.New("clienthistory: invalid client id")
	ErrClientNotFound  = errors.New("clienthistory: client not found")
)

type rangeSpec struct {
	key      string
	duration time.Duration
	bucket   time.Duration
}

func parseRange(raw string) (rangeSpec, error) {
	key := strings.TrimSpace(raw)
	if key == "" {
		key = "24h"
	}
	switch key {
	case "24h":
		return rangeSpec{key: "24h", duration: 24 * time.Hour, bucket: 30 * time.Minute}, nil
	case "7d":
		return rangeSpec{key: "7d", duration: 7 * 24 * time.Hour, bucket: 2 * time.Hour}, nil
	case "30d":
		return rangeSpec{key: "30d", duration: 30 * 24 * time.Hour, bucket: 6 * time.Hour}, nil
	default:
		return rangeSpec{}, ErrInvalidRange
	}
}

// Summary is the aggregate count for the current report.
type Summary struct {
	Clients int `json:"clients"`
	Online  int `json:"online"`
}

// Bucket is one adaptive time slot of the report. Online is the number of
// distinct clients whose interval covers the bucket midpoint.
type Bucket struct {
	Start  int64 `json:"start"`
	End    int64 `json:"end"`
	Online int   `json:"online"`
}

// ClientSummary is one tracked client row in the online-history report.
type ClientSummary struct {
	ClientID        string   `json:"clientId"`
	Name            string   `json:"name"`
	IP              string   `json:"ip"`
	MAC             string   `json:"mac"`
	Online          bool     `json:"online"`
	OnlineSeconds   float64  `json:"onlineSeconds"`
	ObservedSeconds float64  `json:"observedSeconds"`
	OnlinePercent   *float64 `json:"onlinePercent"`
	Sessions        int      `json:"sessions"`
	FirstSeen       int64    `json:"firstSeen"`
	LastSeen        int64    `json:"lastSeen"`
}

// Report is the body of GET /api/clients/history.
type Report struct {
	Range                 string          `json:"range"`
	From                  int64           `json:"from"`
	To                    int64           `json:"to"`
	GeneratedAt           int64           `json:"generatedAt"`
	SampleIntervalSeconds float64         `json:"sampleIntervalSeconds"`
	ObservationAvailable  bool            `json:"observationAvailable"`
	LastSampledAt         *int64          `json:"lastSampledAt"`
	ObservedSince         *int64          `json:"observedSince"`
	SampleCount           int64           `json:"sampleCount"`
	Summary               Summary         `json:"summary"`
	Buckets               []Bucket        `json:"buckets"`
	Clients               []ClientSummary `json:"clients"`
}

// DetailInterval is one observed presence interval of a client.
type DetailInterval struct {
	Start    int64 `json:"start"`
	End      int64 `json:"end"`
	LastSeen int64 `json:"lastSeen"`
	Ongoing  bool  `json:"ongoing"`
}

// DetailBucket is one adaptive time slot for a single client.
type DetailBucket struct {
	Start  int64 `json:"start"`
	End    int64 `json:"end"`
	Online bool  `json:"online"`
}

// Detail is the body of GET /api/clients/history/{clientId}.
type Detail struct {
	ClientID              string           `json:"clientId"`
	Range                 string           `json:"range"`
	From                  int64            `json:"from"`
	To                    int64            `json:"to"`
	GeneratedAt           int64            `json:"generatedAt"`
	SampleIntervalSeconds float64          `json:"sampleIntervalSeconds"`
	Intervals             []DetailInterval `json:"intervals"`
	Buckets               []DetailBucket   `json:"buckets"`
}

type intervalRow struct {
	id         int64
	clientID   string
	name       string
	ip         string
	mac        string
	startedAt  int64
	lastSeenAt int64
	endedAt    sql.NullInt64
}

func (iv intervalRow) endAt() int64 {
	if iv.endedAt.Valid {
		return iv.endedAt.Int64
	}
	return iv.lastSeenAt
}

type metaInfo struct {
	observationAvailable bool
	lastSampledAt        *int64
	observedSince        *int64
	sampleCount          int64
}

func loadMeta(ctx context.Context, tx *sql.Tx) (metaInfo, error) {
	var meta metaInfo
	var latestAvailable sql.NullInt64
	err := tx.QueryRowContext(ctx, `SELECT available FROM client_history_samples ORDER BY sampled_at DESC LIMIT 1`).Scan(&latestAvailable)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return meta, err
	}
	var maxAt, minAt, count sql.NullInt64
	if err := tx.QueryRowContext(ctx,
		`SELECT MAX(sampled_at), MIN(sampled_at), COUNT(*) FROM client_history_samples WHERE available = 1`).
		Scan(&maxAt, &minAt, &count); err != nil {
		return meta, err
	}
	meta.sampleCount = count.Int64
	if meta.sampleCount == 0 {
		return meta, nil
	}
	if maxAt.Valid {
		v := maxAt.Int64
		meta.lastSampledAt = &v
	}
	if minAt.Valid {
		v := minAt.Int64
		meta.observedSince = &v
	}
	// The field reports the state of the most recent attempt; intervals and
	// lastSampledAt keep pointing at the most recent successful observation.
	meta.observationAvailable = latestAvailable.Valid && latestAvailable.Int64 == 1
	return meta, nil
}

func makeBuckets(from, to int64, step time.Duration) []Bucket {
	stepMs := step.Milliseconds()
	if stepMs <= 0 || to <= from {
		return []Bucket{}
	}
	n := int((to - from) / stepMs)
	if n <= 0 {
		return []Bucket{}
	}
	out := make([]Bucket, 0, n)
	for i := 0; i < n; i++ {
		start := from + int64(i)*stepMs
		end := start + stepMs
		if end > to {
			end = to
		}
		out = append(out, Bucket{Start: start, End: end})
	}
	return out
}

func roundPercent(onlineMs, observedMs int64) *float64 {
	if observedMs <= 0 {
		return nil
	}
	pct := float64(onlineMs) / float64(observedMs) * 100
	if pct < 0 {
		pct = 0
	} else if pct > 100 {
		pct = 100
	}
	pct = math.Round(pct*100) / 100
	return &pct
}

// Report computes the online-history report for rangeKey (24h, 7d or 30d).
func (s *Service) Report(ctx context.Context, rangeKey string) (*Report, error) {
	spec, err := parseRange(rangeKey)
	if err != nil {
		return nil, err
	}
	generatedAt := s.now().UTC().UnixMilli()
	to := generatedAt
	from := to - spec.duration.Milliseconds()
	rep := &Report{
		Range:                 spec.key,
		From:                  from,
		To:                    to,
		GeneratedAt:           generatedAt,
		SampleIntervalSeconds: s.pollInterval.Seconds(),
		Buckets:               []Bucket{},
		Clients:               []ClientSummary{},
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	meta, err := loadMeta(ctx, tx)
	if err != nil {
		return nil, err
	}
	rep.ObservationAvailable = meta.observationAvailable
	rep.LastSampledAt = meta.lastSampledAt
	rep.ObservedSince = meta.observedSince
	rep.SampleCount = meta.sampleCount
	if meta.sampleCount == 0 || meta.lastSampledAt == nil || meta.observedSince == nil {
		return rep, nil
	}

	rows, err := tx.QueryContext(ctx,
		`SELECT id, client_id, client_name, ip, mac, started_at, last_seen_at, ended_at
		 FROM client_history_intervals
		 WHERE (started_at <= ? AND last_seen_at >= ?) OR ended_at IS NULL
		 ORDER BY client_id ASC, started_at ASC, id ASC`, to, from)
	if err != nil {
		return nil, err
	}
	var all []intervalRow
	for rows.Next() {
		var iv intervalRow
		if err := rows.Scan(&iv.id, &iv.clientID, &iv.name, &iv.ip, &iv.mac, &iv.startedAt, &iv.lastSeenAt, &iv.endedAt); err != nil {
			_ = rows.Close()
			return nil, err
		}
		all = append(all, iv)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}

	type clientAgg struct {
		info      intervalRow
		intervals []intervalRow
		open      bool
	}
	aggs := make(map[string]*clientAgg)
	for _, iv := range all {
		agg, ok := aggs[iv.clientID]
		if !ok {
			agg = &clientAgg{info: iv}
			aggs[iv.clientID] = agg
		} else {
			// Rows are ordered oldest-first, so the latest row carries the newest labels.
			agg.info = iv
		}
		agg.intervals = append(agg.intervals, iv)
		if !iv.endedAt.Valid {
			agg.open = true
		}
	}

	type lifetime struct {
		first int64
		last  int64
	}
	lifetimes := make(map[string]lifetime, len(aggs))
	statRows, err := tx.QueryContext(ctx,
		`SELECT client_id, MIN(started_at), MAX(last_seen_at) FROM client_history_intervals GROUP BY client_id`)
	if err != nil {
		return nil, err
	}
	for statRows.Next() {
		var clientID string
		var first, last int64
		if err := statRows.Scan(&clientID, &first, &last); err != nil {
			_ = statRows.Close()
			return nil, err
		}
		if _, ok := aggs[clientID]; ok {
			lifetimes[clientID] = lifetime{first: first, last: last}
		}
	}
	if err := statRows.Err(); err != nil {
		_ = statRows.Close()
		return nil, err
	}
	if err := statRows.Close(); err != nil {
		return nil, err
	}

	observedSinceMs := *meta.observedSince
	observedUntil := minInt64(to, *meta.lastSampledAt)
	clients := make([]ClientSummary, 0, len(aggs))
	onlineCount := 0
	for clientID, agg := range aggs {
		lt, ok := lifetimes[clientID]
		if !ok {
			lt = lifetime{first: agg.intervals[0].startedAt, last: agg.intervals[0].lastSeenAt}
			for _, iv := range agg.intervals[1:] {
				lt.first = minInt64(lt.first, iv.startedAt)
				lt.last = maxInt64(lt.last, iv.lastSeenAt)
			}
		}
		var onlineMs int64
		sessions := 0
		for _, iv := range agg.intervals {
			if iv.startedAt > to || iv.lastSeenAt < from {
				continue
			}
			sessions++
			start := maxInt64(iv.startedAt, from)
			end := minInt64(iv.endAt(), to)
			if end > start {
				onlineMs += end - start
			}
		}
		observedStart := maxInt64(from, observedSinceMs, lt.first)
		observedEnd := observedUntil
		if observedEnd < observedStart {
			observedEnd = observedStart
		}
		observedMs := observedEnd - observedStart
		if observedMs < 0 {
			observedMs = 0
		}
		if onlineMs > observedMs {
			onlineMs = observedMs
		}
		current := meta.observationAvailable && agg.open
		if current {
			onlineCount++
		}
		clients = append(clients, ClientSummary{
			ClientID:        clientID,
			Name:            agg.info.name,
			IP:              agg.info.ip,
			MAC:             agg.info.mac,
			Online:          current,
			OnlineSeconds:   float64(onlineMs) / 1000,
			ObservedSeconds: float64(observedMs) / 1000,
			OnlinePercent:   roundPercent(onlineMs, observedMs),
			Sessions:        sessions,
			FirstSeen:       lt.first,
			LastSeen:        lt.last,
		})
	}
	sort.Slice(clients, func(i, j int) bool { return clients[i].ClientID < clients[j].ClientID })

	buckets := makeBuckets(from, to, spec.bucket)
	for i := range buckets {
		probe, ok := historyBucketProbe(buckets[i].Start, buckets[i].End, observedSinceMs, observedUntil)
		if !ok {
			continue
		}
		count := 0
		for _, agg := range aggs {
			for _, iv := range agg.intervals {
				if iv.startedAt <= probe && probe <= iv.endAt() {
					count++
					break
				}
			}
		}
		buckets[i].Online = count
	}

	rep.Buckets = buckets
	rep.Clients = clients
	rep.Summary = Summary{Clients: len(clients), Online: onlineCount}
	return rep, nil
}

// Detail returns observed intervals and per-bucket presence for one client.
func (s *Service) Detail(ctx context.Context, rawClientID, rangeKey string) (*Detail, error) {
	clientID, ok := normalizeClientID(rawClientID)
	if !ok {
		return nil, ErrInvalidClientID
	}
	spec, err := parseRange(rangeKey)
	if err != nil {
		return nil, err
	}
	generatedAt := s.now().UTC().UnixMilli()
	to := generatedAt
	from := to - spec.duration.Milliseconds()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var exists int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM client_history_intervals WHERE client_id = ? LIMIT 1`, clientID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrClientNotFound
	}
	if err != nil {
		return nil, err
	}

	rows, err := tx.QueryContext(ctx,
		`SELECT id, client_id, client_name, ip, mac, started_at, last_seen_at, ended_at
		 FROM client_history_intervals
		 WHERE client_id = ? AND ((started_at <= ? AND last_seen_at >= ?) OR ended_at IS NULL)
		 ORDER BY started_at ASC, id ASC`, clientID, to, from)
	if err != nil {
		return nil, err
	}
	var all []intervalRow
	for rows.Next() {
		var iv intervalRow
		if err := rows.Scan(&iv.id, &iv.clientID, &iv.name, &iv.ip, &iv.mac, &iv.startedAt, &iv.lastSeenAt, &iv.endedAt); err != nil {
			_ = rows.Close()
			return nil, err
		}
		all = append(all, iv)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}

	detail := &Detail{
		ClientID:              clientID,
		Range:                 spec.key,
		From:                  from,
		To:                    to,
		GeneratedAt:           generatedAt,
		SampleIntervalSeconds: s.pollInterval.Seconds(),
		Intervals:             make([]DetailInterval, 0, len(all)),
		Buckets:               []DetailBucket{},
	}
	for _, iv := range all {
		detail.Intervals = append(detail.Intervals, DetailInterval{
			Start:    iv.startedAt,
			End:      iv.endAt(),
			LastSeen: iv.lastSeenAt,
			Ongoing:  !iv.endedAt.Valid,
		})
	}
	meta, err := loadMeta(ctx, tx)
	if err != nil {
		return nil, err
	}
	observedSince, observedUntil := int64(0), int64(0)
	if meta.observedSince != nil && meta.lastSampledAt != nil {
		observedSince, observedUntil = *meta.observedSince, minInt64(to, *meta.lastSampledAt)
	}
	for _, b := range makeBuckets(from, to, spec.bucket) {
		probe, ok := historyBucketProbe(b.Start, b.End, observedSince, observedUntil)
		online := false
		if ok {
			for _, iv := range all {
				if iv.startedAt <= probe && probe <= iv.endAt() {
					online = true
					break
				}
			}
		}
		detail.Buckets = append(detail.Buckets, DetailBucket{Start: b.Start, End: b.End, Online: online})
	}
	return detail, nil
}

// historyBucketProbe returns the instant sampled for a chart bucket. It starts
// at the bucket midpoint but clamps to the actually observed half-open window,
// so a fresh deployment's current bucket reflects the first real sample instead
// of the future or an unobserved midpoint. Buckets entirely outside that window
// carry no observation and are left empty.
func historyBucketProbe(start, end, observedSince, observedUntil int64) (int64, bool) {
	if observedUntil < observedSince || end < observedSince || start > observedUntil {
		return 0, false
	}
	probe := start + (end-start)/2
	if probe >= observedSince && probe <= observedUntil {
		return probe, true
	}
	// The bucket containing the latest successful sample is still live (or was
	// cut short when sampling stopped): report its latest observed state when
	// its midpoint lies outside the observed window (e.g. fresh deployment).
	if observedUntil >= start && observedUntil <= end {
		return observedUntil, true
	}
	return 0, false
}

func minInt64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

func maxInt64(values ...int64) int64 {
	if len(values) == 0 {
		return 0
	}
	m := values[0]
	for _, v := range values[1:] {
		if v > m {
			m = v
		}
	}
	return m
}
