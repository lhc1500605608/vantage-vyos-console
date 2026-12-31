// Package clienthistory records observed LAN clients over time and serves
// online-history reports. Observation is evidence-based: a client is "online"
// only while it is present in a successful neighbour/lease sample.
package clienthistory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	DefaultPollInterval = 30 * time.Second
	DefaultRetention    = 90 * 24 * time.Hour
	MaxClientIDBytes    = 160
)

// ObservedClient is one endpoint reported by the live client inventory.
// Only entries with Online=true are recorded by the sampler.
type ObservedClient struct {
	ID        string
	Name      string
	IP        string
	MAC       string
	Online    bool
	Interface string
}

// Sample is one poll of the client inventory. Available is false when neither
// neighbour nor lease data could be read; such samples never close intervals.
type Sample struct {
	Clients   []ObservedClient
	Available bool
	At        time.Time
}

// Provider returns the current observed clients. It is wired to the router by
// the caller so this package stays independent of router internals.
type Provider func(context.Context) (Sample, error)

// Options configures sampling cadence and retention.
type Options struct {
	PollInterval time.Duration
	Retention    time.Duration
	Now          func() time.Time
}

// Service owns the history schema, sampler and HTTP handlers.
type Service struct {
	db           *sql.DB
	provider     Provider
	pollInterval time.Duration
	retention    time.Duration
	now          func() time.Time

	sampleMu sync.Mutex // serializes provider calls and writes

	stateMu sync.Mutex
	running bool
	cancel  context.CancelFunc
	done    chan struct{}
}

const schema = `
CREATE TABLE IF NOT EXISTS client_history_intervals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  client_id TEXT NOT NULL,
  client_name TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '',
  mac TEXT NOT NULL DEFAULT '',
  started_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  ended_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_client_history_intervals_client
  ON client_history_intervals(client_id, started_at);
CREATE INDEX IF NOT EXISTS idx_client_history_intervals_window
  ON client_history_intervals(started_at, last_seen_at);
CREATE INDEX IF NOT EXISTS idx_client_history_intervals_ended
  ON client_history_intervals(ended_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_client_history_intervals_one_open
  ON client_history_intervals(client_id) WHERE ended_at IS NULL;

CREATE TABLE IF NOT EXISTS client_history_samples (
  sampled_at INTEGER PRIMARY KEY,
  available INTEGER NOT NULL CHECK (available IN (0, 1)),
  observed_count INTEGER NOT NULL DEFAULT 0
);
`

// New builds the service, ensures its schema and prunes rows older than the retention window.
func New(db *sql.DB, provider Provider, opts Options) (*Service, error) {
	if db == nil {
		return nil, errors.New("clienthistory: nil database")
	}
	if provider == nil {
		return nil, errors.New("clienthistory: nil provider")
	}
	interval := opts.PollInterval
	if interval <= 0 {
		interval = DefaultPollInterval
	}
	retention := opts.Retention
	if retention <= 0 {
		retention = DefaultRetention
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	s := &Service{
		db:           db,
		provider:     provider,
		pollInterval: interval,
		retention:    retention,
		now:          now,
	}
	if _, err := db.Exec(schema); err != nil {
		return nil, fmt.Errorf("clienthistory: ensure schema: %w", err)
	}
	if err := s.prune(now().UnixMilli()); err != nil {
		return nil, fmt.Errorf("clienthistory: initial prune: %w", err)
	}
	return s, nil
}

// NewModule is an alias for New for callers that wire modules uniformly.
func NewModule(db *sql.DB, provider Provider, opts Options) (*Service, error) {
	return New(db, provider, opts)
}

// Start runs one immediate sample and then samples every PollInterval until
// ctx is cancelled or Stop is called. Calling Start while already running is a no-op.
func (s *Service) Start(ctx context.Context) {
	if s == nil || s.db == nil || s.provider == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s.stateMu.Lock()
	if s.running {
		s.stateMu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	s.running = true
	s.cancel = cancel
	s.done = done
	interval := s.pollInterval
	s.stateMu.Unlock()

	go func() {
		defer close(done)
		defer func() {
			s.stateMu.Lock()
			if s.done == done {
				s.running = false
				s.cancel = nil
				s.done = nil
			}
			s.stateMu.Unlock()
		}()
		_ = s.Collect(runCtx)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				_ = s.Collect(runCtx)
			}
		}
	}()
}

// Stop cancels the sampler and waits for it to exit. It is safe to call more
// than once and safe to call after Start was never called.
func (s *Service) Stop() {
	if s == nil {
		return
	}
	s.stateMu.Lock()
	cancel := s.cancel
	done := s.done
	s.cancel = nil
	s.stateMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

// Collect performs one provider call and persists the observation.
// Provider errors are returned after recording an unavailable attempt. Context
// cancellation does not write a sample.
func (s *Service) Collect(ctx context.Context) error {
	if s == nil || s.db == nil || s.provider == nil {
		return errors.New("clienthistory: service not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s.sampleMu.Lock()
	defer s.sampleMu.Unlock()

	sample, err := s.provider(ctx)
	now := s.now().UTC()
	if err != nil {
		if ctx.Err() != nil {
			return err
		}
		if recErr := s.recordUnavailable(ctx, now); recErr != nil {
			return errors.Join(err, recErr)
		}
		return err
	}
	at := sample.At
	if at.IsZero() {
		at = now
	}
	at = at.UTC()
	if !sample.Available {
		return s.recordUnavailable(ctx, at)
	}
	return s.recordAvailable(ctx, normalizeObserved(sample.Clients), at)
}

// SampleOnce is an alias for Collect for deterministic tests and manual polls.
func (s *Service) SampleOnce(ctx context.Context) error { return s.Collect(ctx) }

func (s *Service) recordUnavailable(ctx context.Context, at time.Time) error {
	atMs := at.UnixMilli()
	return s.withTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO client_history_samples (sampled_at, available, observed_count) VALUES (?, 0, 0)
			 ON CONFLICT(sampled_at) DO UPDATE SET available = 0, observed_count = 0`, atMs); err != nil {
			return err
		}
		return s.pruneTx(ctx, tx, atMs)
	})
}

func (s *Service) recordAvailable(ctx context.Context, clients []ObservedClient, at time.Time) error {
	atMs := at.UnixMilli()
	return s.withTx(ctx, func(tx *sql.Tx) error {
		type openInterval struct {
			id         int64
			lastSeenAt int64
		}
		rows, err := tx.QueryContext(ctx, `SELECT id, client_id, last_seen_at FROM client_history_intervals WHERE ended_at IS NULL`)
		if err != nil {
			return err
		}
		open := make(map[string]openInterval)
		for rows.Next() {
			var id, lastSeen int64
			var clientID string
			if err := rows.Scan(&id, &clientID, &lastSeen); err != nil {
				_ = rows.Close()
				return err
			}
			open[clientID] = openInterval{id: id, lastSeenAt: lastSeen}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}

		observed := make(map[string]struct{}, len(clients))
		for _, c := range clients {
			observed[c.ID] = struct{}{}
			if cur, ok := open[c.ID]; ok {
				lastSeen := cur.lastSeenAt
				if atMs > lastSeen {
					lastSeen = atMs
				}
				if _, err := tx.ExecContext(ctx,
					`UPDATE client_history_intervals
					 SET client_name = ?, ip = ?, mac = ?, last_seen_at = ?
					 WHERE id = ? AND ended_at IS NULL`,
					c.Name, c.IP, c.MAC, lastSeen, cur.id); err != nil {
					return err
				}
				continue
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO client_history_intervals
				 (client_id, client_name, ip, mac, started_at, last_seen_at, ended_at)
				 VALUES (?, ?, ?, ?, ?, ?, NULL)`,
				c.ID, c.Name, c.IP, c.MAC, atMs, atMs); err != nil {
				return err
			}
		}

		for clientID, cur := range open {
			if _, ok := observed[clientID]; ok {
				continue
			}
			// Close at the last evidence of presence, never at the absence sample time.
			if _, err := tx.ExecContext(ctx,
				`UPDATE client_history_intervals SET ended_at = last_seen_at WHERE id = ? AND ended_at IS NULL`,
				cur.id); err != nil {
				return err
			}
		}

		if _, err := tx.ExecContext(ctx,
			`INSERT INTO client_history_samples (sampled_at, available, observed_count) VALUES (?, 1, ?)
			 ON CONFLICT(sampled_at) DO UPDATE SET available = 1, observed_count = excluded.observed_count`,
			atMs, len(clients)); err != nil {
			return err
		}
		return s.pruneTx(ctx, tx, atMs)
	})
}

func (s *Service) withTx(ctx context.Context, fn func(*sql.Tx) error) (err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback()
			panic(p)
		}
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Service) prune(referenceMs int64) error {
	return s.withTx(context.Background(), func(tx *sql.Tx) error {
		return s.pruneTx(context.Background(), tx, referenceMs)
	})
}

func (s *Service) pruneTx(ctx context.Context, tx *sql.Tx, referenceMs int64) error {
	if s.retention <= 0 {
		return nil
	}
	cutoff := referenceMs - s.retention.Milliseconds()
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM client_history_intervals WHERE ended_at IS NOT NULL AND ended_at < ?`, cutoff); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM client_history_samples WHERE sampled_at < ?`, cutoff); err != nil {
		return err
	}
	return nil
}

func normalizeObserved(clients []ObservedClient) []ObservedClient {
	seen := make(map[string]ObservedClient, len(clients))
	for _, c := range clients {
		if !c.Online {
			continue
		}
		id, ok := normalizeClientID(c.ID)
		if !ok {
			continue
		}
		clean := ObservedClient{
			ID:     id,
			Name:   cleanLabel(c.Name, 128),
			IP:     cleanLabel(c.IP, 64),
			MAC:    cleanLabel(c.MAC, 64),
			Online: true,
		}
		if existing, ok := seen[id]; ok {
			if clean.Name != "" {
				existing.Name = clean.Name
			}
			if clean.IP != "" {
				existing.IP = clean.IP
			}
			if clean.MAC != "" {
				existing.MAC = clean.MAC
			}
			seen[id] = existing
			continue
		}
		seen[id] = clean
	}
	out := make([]ObservedClient, 0, len(seen))
	for _, c := range seen {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// normalizeClientID trims and canonicalizes mac:/ip: ids to match client
// metadata keys. Other opaque ids are accepted when non-empty, valid UTF-8,
// control-free and at most MaxClientIDBytes long.
func normalizeClientID(raw string) (string, bool) {
	id := strings.TrimSpace(raw)
	if id == "" || len(id) > MaxClientIDBytes || !utf8.ValidString(id) {
		return "", false
	}
	for _, r := range id {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	if rest, ok := strings.CutPrefix(id, "mac:"); ok {
		mac, err := net.ParseMAC(rest)
		if err != nil || len(mac) != 6 {
			return "", false
		}
		return "mac:" + strings.ToLower(mac.String()), true
	}
	if rest, ok := strings.CutPrefix(id, "ip:"); ok {
		addr, err := netip.ParseAddr(rest)
		if err != nil {
			return "", false
		}
		return "ip:" + addr.Unmap().String(), true
	}
	return id, true
}

func cleanLabel(raw string, maxRunes int) string {
	value := strings.ToValidUTF8(raw, "\uFFFD")
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, value)
	value = strings.TrimSpace(value)
	if maxRunes > 0 {
		runes := []rune(value)
		if len(runes) > maxRunes {
			value = string(runes[:maxRunes])
		}
	}
	return value
}
