package clienthistory

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	c.t = t
	c.mu.Unlock()
}

type fakeProvider struct {
	mu     sync.Mutex
	sample Sample
	err    error
	calls  atomic.Int64
}

func (p *fakeProvider) Provide(context.Context) (Sample, error) {
	p.calls.Add(1)
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sample, p.err
}

func (p *fakeProvider) Set(sample Sample) {
	p.mu.Lock()
	p.sample = sample
	p.err = nil
	p.mu.Unlock()
}

func (p *fakeProvider) SetErr(err error) {
	p.mu.Lock()
	p.err = err
	p.mu.Unlock()
}

func newTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "history.sqlite"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func newTestService(t *testing.T, db *sql.DB, provider Provider, clock *fakeClock, retention time.Duration) *Service {
	t.Helper()
	opts := Options{PollInterval: 30 * time.Second, Retention: retention, Now: clock.Now}
	svc, err := New(db, provider, opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return svc
}

func online(mac, name, ip string) ObservedClient {
	return ObservedClient{ID: "mac:" + mac, Name: name, IP: ip, MAC: mac, Online: true}
}

func reportAt(t *testing.T, svc *Service, rangeKey string) *Report {
	t.Helper()
	rep, err := svc.Report(context.Background(), rangeKey)
	if err != nil {
		t.Fatalf("Report(%s): %v", rangeKey, err)
	}
	return rep
}

func findClient(t *testing.T, rep *Report, id string) ClientSummary {
	t.Helper()
	for _, c := range rep.Clients {
		if c.ClientID == id {
			return c
		}
	}
	t.Fatalf("client %q not in report (have %d)", id, len(rep.Clients))
	return ClientSummary{}
}

func TestCollectPresentAbsentReturnedAndUnavailable(t *testing.T) {
	db := newTestDB(t)
	clock := &fakeClock{t: time.Date(2026, 2, 3, 10, 0, 0, 0, time.UTC)}
	provider := &fakeProvider{}
	svc := newTestService(t, db, provider.Provide, clock, DefaultRetention)
	ctx := context.Background()
	a := online("aa:aa:aa:aa:aa:01", "Alpha", "192.168.1.10")
	b := online("bb:bb:bb:bb:bb:02", "Bravo", "192.168.1.11")
	start := clock.Now()
	t0 := start.UnixMilli()
	t3 := start.Add(90 * time.Second).UnixMilli()
	t5 := start.Add(180 * time.Second).UnixMilli()

	provider.Set(Sample{Clients: []ObservedClient{a, b}, Available: true})
	if err := svc.Collect(ctx); err != nil {
		t.Fatalf("collect t0: %v", err)
	}
	clock.Set(start.Add(30 * time.Second))
	provider.Set(Sample{Clients: []ObservedClient{a}, Available: true})
	if err := svc.Collect(ctx); err != nil {
		t.Fatalf("collect t1: %v", err)
	}
	clock.Set(start.Add(60 * time.Second))
	if err := svc.Collect(ctx); err != nil {
		t.Fatalf("collect t2: %v", err)
	}
	clock.Set(start.Add(90 * time.Second))
	provider.Set(Sample{Clients: []ObservedClient{a, b}, Available: true})
	if err := svc.Collect(ctx); err != nil {
		t.Fatalf("collect t3: %v", err)
	}

	var closedB struct {
		started, lastSeen, ended sql.NullInt64
	}
	if err := db.QueryRow(`SELECT started_at, last_seen_at, ended_at FROM client_history_intervals
		WHERE client_id = 'mac:bb:bb:bb:bb:bb:02' AND ended_at IS NOT NULL`).Scan(&closedB.started, &closedB.lastSeen, &closedB.ended); err != nil {
		t.Fatalf("query closed B: %v", err)
	}
	if closedB.started.Int64 != t0 || closedB.lastSeen.Int64 != t0 || closedB.ended.Int64 != t0 {
		t.Fatalf("closed B interval = %+v, want [%d,%d]", closedB, t0, t0)
	}

	clock.Set(start.Add(120 * time.Second))
	rep := reportAt(t, svc, "24h")
	if !rep.ObservationAvailable || rep.SampleCount != 4 {
		t.Fatalf("observation = %v samples=%d, want true/4", rep.ObservationAvailable, rep.SampleCount)
	}
	if rep.LastSampledAt == nil || *rep.LastSampledAt != t3 || rep.ObservedSince == nil || *rep.ObservedSince != t0 {
		t.Fatalf("meta = last %v since %v, want %d/%d", rep.LastSampledAt, rep.ObservedSince, t3, t0)
	}
	if rep.Summary.Clients != 2 || rep.Summary.Online != 2 {
		t.Fatalf("summary = %+v, want 2 clients 2 online", rep.Summary)
	}
	alpha := findClient(t, rep, a.ID)
	if !alpha.Online || alpha.OnlineSeconds != 90 || alpha.ObservedSeconds != 90 || alpha.OnlinePercent == nil || *alpha.OnlinePercent != 100 || alpha.Sessions != 1 {
		t.Fatalf("alpha = %+v", alpha)
	}
	if alpha.Name != "Alpha" || alpha.IP != a.IP || alpha.MAC != a.MAC {
		t.Fatalf("alpha labels = %+v", alpha)
	}
	bravo := findClient(t, rep, b.ID)
	if !bravo.Online || bravo.OnlineSeconds != 0 || bravo.ObservedSeconds != 90 || bravo.OnlinePercent == nil || *bravo.OnlinePercent != 0 || bravo.Sessions != 2 {
		t.Fatalf("bravo = %+v", bravo)
	}

	var intervalCount, openCount int
	if err := db.QueryRow(`SELECT COUNT(*), SUM(CASE WHEN ended_at IS NULL THEN 1 ELSE 0 END) FROM client_history_intervals`).Scan(&intervalCount, &openCount); err != nil {
		t.Fatalf("count intervals: %v", err)
	}
	if intervalCount != 3 || openCount != 2 {
		t.Fatalf("intervals total=%d open=%d, want 3/2", intervalCount, openCount)
	}

	// Unavailable sample: intervals stay open, observation is flagged unavailable.
	clock.Set(start.Add(120 * time.Second))
	provider.Set(Sample{Clients: []ObservedClient{a}, Available: false})
	if err := svc.Collect(ctx); err != nil {
		t.Fatalf("collect unavailable: %v", err)
	}
	clock.Set(start.Add(150 * time.Second))
	rep = reportAt(t, svc, "24h")
	if rep.ObservationAvailable {
		t.Fatal("observationAvailable should be false after unavailable sample")
	}
	if rep.LastSampledAt == nil || *rep.LastSampledAt != t3 || rep.SampleCount != 4 {
		t.Fatalf("unavailable advanced successful meta: last=%v count=%d", rep.LastSampledAt, rep.SampleCount)
	}
	if rep.Summary.Online != 0 {
		t.Fatalf("summary.online = %d, want 0 while observation unavailable", rep.Summary.Online)
	}
	for _, c := range rep.Clients {
		if c.Online {
			t.Fatalf("client %s reported online while observation unavailable", c.ClientID)
		}
	}
	var afterUnavailable int
	if err := db.QueryRow(`SELECT COUNT(*) FROM client_history_intervals WHERE ended_at IS NULL`).Scan(&afterUnavailable); err != nil {
		t.Fatalf("count open after unavailable: %v", err)
	}
	if afterUnavailable != 2 {
		t.Fatalf("open intervals after unavailable = %d, want 2", afterUnavailable)
	}

	// Provider error: also does not close intervals or advance successful meta.
	providerErr := errors.New("router unreachable")
	provider.SetErr(providerErr)
	clock.Set(start.Add(150 * time.Second))
	if err := svc.Collect(ctx); !errors.Is(err, providerErr) {
		t.Fatalf("Collect error = %v, want provider error", err)
	}
	rep = reportAt(t, svc, "24h")
	if rep.ObservationAvailable || rep.LastSampledAt == nil || *rep.LastSampledAt != t3 || rep.SampleCount != 4 {
		t.Fatalf("provider error changed meta: %+v", rep)
	}
	var openAfterErr int
	if err := db.QueryRow(`SELECT COUNT(*) FROM client_history_intervals WHERE ended_at IS NULL`).Scan(&openAfterErr); err != nil {
		t.Fatalf("count open after error: %v", err)
	}
	if openAfterErr != 2 {
		t.Fatalf("open intervals after provider error = %d, want 2", openAfterErr)
	}

	// Available again: B is gone and closes at its last evidence (t3), not at t5.
	clock.Set(start.Add(180 * time.Second))
	provider.Set(Sample{Clients: []ObservedClient{a}, Available: true})
	if err := svc.Collect(ctx); err != nil {
		t.Fatalf("collect t5: %v", err)
	}
	var endedB sql.NullInt64
	if err := db.QueryRow(`SELECT ended_at FROM client_history_intervals
		WHERE client_id = 'mac:bb:bb:bb:bb:bb:02' AND ended_at IS NOT NULL
		ORDER BY started_at DESC LIMIT 1`).Scan(&endedB); err != nil {
		t.Fatalf("query closed B at t5: %v", err)
	}
	if endedB.Int64 != t3 {
		t.Fatalf("B closed at %d, want last seen %d", endedB.Int64, t3)
	}
	rep = reportAt(t, svc, "24h")
	if !rep.ObservationAvailable || rep.LastSampledAt == nil || *rep.LastSampledAt != t5 || rep.SampleCount != 5 {
		t.Fatalf("after recovery: available=%v last=%v count=%d", rep.ObservationAvailable, rep.LastSampledAt, rep.SampleCount)
	}
	alpha = findClient(t, rep, a.ID)
	if !alpha.Online || alpha.OnlineSeconds != 180 || alpha.ObservedSeconds != 180 || alpha.OnlinePercent == nil || *alpha.OnlinePercent != 100 {
		t.Fatalf("alpha after recovery = %+v", alpha)
	}
	bravo = findClient(t, rep, b.ID)
	if bravo.Online || bravo.OnlineSeconds != 0 || bravo.ObservedSeconds != 180 || bravo.OnlinePercent == nil || *bravo.OnlinePercent != 0 || bravo.Sessions != 2 {
		t.Fatalf("bravo after recovery = %+v", bravo)
	}
	if rep.Summary.Clients != 2 || rep.Summary.Online != 1 {
		t.Fatalf("summary after recovery = %+v", rep.Summary)
	}
}

func expectedBucketOnline(mid, now time.Time, aStart, aEnd, bStart time.Time) int {
	count := 0
	if !mid.Before(bStart) && !mid.After(now) {
		count++
	}
	if !mid.Before(aStart) && !mid.After(aEnd) {
		count++
	}
	return count
}

func TestReportRangesPercentagesAndBuckets(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, 2, 3, 12, 0, 0, 0, time.UTC)
	clock := &fakeClock{t: now.Add(-6 * time.Hour)}
	provider := &fakeProvider{}
	svc := newTestService(t, db, provider.Provide, clock, DefaultRetention)
	ctx := context.Background()
	a := online("aa:aa:aa:aa:aa:01", "Alpha", "192.168.1.10")
	b := online("bb:bb:bb:bb:bb:02", "Bravo", "192.168.1.11")
	aStart := now.Add(-4 * time.Hour)
	aEnd := now.Add(-1 * time.Hour)
	bStart := now.Add(-6 * time.Hour)

	for ts := now.Add(-6 * time.Hour); !ts.After(now); ts = ts.Add(30 * time.Minute) {
		clock.Set(ts)
		var clients []ObservedClient
		if !ts.Before(aStart) && !ts.After(aEnd) {
			clients = append(clients, a)
		}
		clients = append(clients, b)
		provider.Set(Sample{Clients: clients, Available: true})
		if err := svc.Collect(ctx); err != nil {
			t.Fatalf("collect %s: %v", ts, err)
		}
	}
	clock.Set(now)

	cases := []struct {
		key      string
		from     time.Time
		step     time.Duration
		buckets  int
		alphaPct float64
	}{
		{"24h", now.Add(-24 * time.Hour), 30 * time.Minute, 48, 75},
		{"7d", now.Add(-7 * 24 * time.Hour), 2 * time.Hour, 84, 75},
		{"30d", now.Add(-30 * 24 * time.Hour), 6 * time.Hour, 120, 75},
	}
	for _, tc := range cases {
		rep := reportAt(t, svc, tc.key)
		if rep.Range != tc.key || rep.From != tc.from.UnixMilli() || rep.To != now.UnixMilli() || rep.GeneratedAt != now.UnixMilli() {
			t.Fatalf("%s window = %+v", tc.key, rep)
		}
		if rep.SampleIntervalSeconds != 30 {
			t.Fatalf("%s sampleIntervalSeconds = %v", tc.key, rep.SampleIntervalSeconds)
		}
		if rep.SampleCount != 13 {
			t.Fatalf("%s sampleCount = %d, want 13", tc.key, rep.SampleCount)
		}
		if len(rep.Buckets) != tc.buckets {
			t.Fatalf("%s buckets = %d, want %d", tc.key, len(rep.Buckets), tc.buckets)
		}
		if rep.Summary.Clients != 2 || rep.Summary.Online != 1 {
			t.Fatalf("%s summary = %+v", tc.key, rep.Summary)
		}
		alpha := findClient(t, rep, a.ID)
		if alpha.Online || alpha.OnlineSeconds != 10800 || alpha.ObservedSeconds != 14400 || alpha.OnlinePercent == nil || *alpha.OnlinePercent != tc.alphaPct || alpha.Sessions != 1 {
			t.Fatalf("%s alpha = %+v pct=%v", tc.key, alpha, alpha.OnlinePercent)
		}
		bravo := findClient(t, rep, b.ID)
		if bravo.OnlineSeconds != 21600 || bravo.ObservedSeconds != 21600 || bravo.OnlinePercent == nil || *bravo.OnlinePercent != 100 || bravo.Sessions != 1 {
			t.Fatalf("%s bravo = %+v", tc.key, bravo)
		}
		stepMs := tc.step.Milliseconds()
		for i, bucket := range rep.Buckets {
			start := tc.from.UnixMilli() + int64(i)*stepMs
			end := start + stepMs
			if bucket.Start != start || bucket.End != end {
				t.Fatalf("%s bucket %d = [%d,%d], want [%d,%d]", tc.key, i, bucket.Start, bucket.End, start, end)
			}
			mid := time.UnixMilli(start + (end-start)/2)
			want := expectedBucketOnline(mid, now, aStart, aEnd, bStart)
			if bucket.Online != want {
				t.Fatalf("%s bucket %d mid=%s online=%d, want %d", tc.key, i, mid, bucket.Online, want)
			}
		}
	}
	if _, err := svc.Report(ctx, "1y"); !errors.Is(err, ErrInvalidRange) {
		t.Fatalf("invalid range error = %v, want ErrInvalidRange", err)
	}
	// Default range.
	rep := reportAt(t, svc, "")
	if rep.Range != "24h" {
		t.Fatalf("default range = %q, want 24h", rep.Range)
	}
}

func TestReportDenominatorUsesLifetimeFirstSeenWithinWindow(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, 2, 4, 12, 0, 0, 0, time.UTC)
	clock := &fakeClock{t: now.Add(-30 * time.Hour)}
	provider := &fakeProvider{}
	svc := newTestService(t, db, provider.Provide, clock, DefaultRetention)
	ctx := context.Background()
	c := online("cc:cc:cc:cc:cc:03", "Charlie", "192.168.1.12")

	for ts := now.Add(-30 * time.Hour); !ts.After(now); ts = ts.Add(30 * time.Minute) {
		clock.Set(ts)
		early := ts.Before(now.Add(-28*time.Hour + time.Minute))
		late := !ts.Before(now.Add(-2 * time.Hour))
		var clients []ObservedClient
		if early || late {
			clients = []ObservedClient{c}
		}
		provider.Set(Sample{Clients: clients, Available: true})
		if err := svc.Collect(ctx); err != nil {
			t.Fatalf("collect %s: %v", ts, err)
		}
	}
	clock.Set(now)
	rep := reportAt(t, svc, "24h")
	from := now.Add(-24 * time.Hour).UnixMilli()
	charlie := findClient(t, rep, c.ID)
	if charlie.FirstSeen != now.Add(-30*time.Hour).UnixMilli() {
		t.Fatalf("firstSeen = %d, want %d", charlie.FirstSeen, now.Add(-30*time.Hour).UnixMilli())
	}
	if charlie.OnlineSeconds != 7200 {
		t.Fatalf("onlineSeconds = %v, want 7200", charlie.OnlineSeconds)
	}
	if charlie.ObservedSeconds != 86400 {
		t.Fatalf("observedSeconds = %v, want 86400", charlie.ObservedSeconds)
	}
	if charlie.OnlinePercent == nil || *charlie.OnlinePercent != 8.33 {
		t.Fatalf("onlinePercent = %v, want 8.33", charlie.OnlinePercent)
	}
	if charlie.Sessions != 1 {
		t.Fatalf("sessions = %d, want 1", charlie.Sessions)
	}
	if !charlie.Online {
		t.Fatal("charlie should be currently online")
	}
	// Only the final four 30-minute buckets have a midpoint inside the last 2 hours.
	onlineBuckets := 0
	for _, bucket := range rep.Buckets {
		if bucket.Online == 1 {
			onlineBuckets++
			if bucket.Start < from+22*time.Hour.Milliseconds() {
				t.Fatalf("unexpected online bucket at %d", bucket.Start)
			}
		}
	}
	if onlineBuckets != 4 {
		t.Fatalf("online buckets = %d, want 4", onlineBuckets)
	}
}

func TestReportSingleSampleHasUnknownPercent(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, 2, 5, 9, 0, 0, 0, time.UTC)
	clock := &fakeClock{t: now}
	provider := &fakeProvider{sample: Sample{Available: true, Clients: []ObservedClient{online("dd:dd:dd:dd:dd:04", "Delta", "192.168.1.13")}}}
	svc := newTestService(t, db, provider.Provide, clock, DefaultRetention)
	if err := svc.Collect(context.Background()); err != nil {
		t.Fatalf("collect: %v", err)
	}
	rep := reportAt(t, svc, "24h")
	delta := findClient(t, rep, "mac:dd:dd:dd:dd:dd:04")
	if delta.ObservedSeconds != 0 || delta.OnlineSeconds != 0 || delta.OnlinePercent != nil {
		t.Fatalf("single sample = %+v, want zero observed and nil percent", delta)
	}
	if delta.Sessions != 1 || !delta.Online {
		t.Fatalf("single sample state = %+v", delta)
	}
	// The current bucket must reflect the real first sample even though the
	// bucket midpoint lies before or after it.
	if len(rep.Buckets) == 0 || rep.Buckets[len(rep.Buckets)-1].Online != 1 {
		t.Fatalf("single sample current bucket = %+v, want online 1", rep.Buckets)
	}
	detail, err := svc.Detail(context.Background(), "mac:dd:dd:dd:dd:dd:04", "24h")
	if err != nil {
		t.Fatalf("detail: %v", err)
	}
	if len(detail.Buckets) == 0 || !detail.Buckets[len(detail.Buckets)-1].Online {
		t.Fatalf("detail current bucket did not reflect first sample")
	}
}

func TestReportEmptyAndNoSamples(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, 2, 6, 9, 0, 0, 0, time.UTC)
	clock := &fakeClock{t: now}
	provider := &fakeProvider{}
	svc := newTestService(t, db, provider.Provide, clock, DefaultRetention)
	rep := reportAt(t, svc, "")
	if rep.Range != "24h" || rep.ObservationAvailable || rep.LastSampledAt != nil || rep.ObservedSince != nil || rep.SampleCount != 0 {
		t.Fatalf("empty report = %+v", rep)
	}
	if rep.Clients == nil || len(rep.Clients) != 0 || rep.Buckets == nil || len(rep.Buckets) != 0 {
		t.Fatalf("empty arrays expected: clients=%#v buckets=%#v", rep.Clients, rep.Buckets)
	}
	if rep.Summary.Clients != 0 || rep.Summary.Online != 0 {
		t.Fatalf("empty summary = %+v", rep.Summary)
	}

	// An available sample with zero observed clients is still a real observation.
	provider.Set(Sample{Available: true})
	clock.Set(now.Add(30 * time.Second))
	if err := svc.Collect(context.Background()); err != nil {
		t.Fatalf("collect empty: %v", err)
	}
	rep = reportAt(t, svc, "7d")
	if !rep.ObservationAvailable || rep.SampleCount != 1 || rep.LastSampledAt == nil || rep.ObservedSince == nil {
		t.Fatalf("available empty sample meta = %+v", rep)
	}
	if len(rep.Buckets) != 84 || len(rep.Clients) != 0 || rep.Summary.Clients != 0 {
		t.Fatalf("available empty sample report = buckets %d clients %d", len(rep.Buckets), len(rep.Clients))
	}
	for _, bucket := range rep.Buckets {
		if bucket.Online != 0 {
			t.Fatalf("bucket online = %d, want 0", bucket.Online)
		}
	}
}

func TestRetentionPrunesClosedIntervalsAndSamples(t *testing.T) {
	db := newTestDB(t)
	t0 := time.Date(2026, 2, 7, 10, 0, 0, 0, time.UTC)
	clock := &fakeClock{t: t0}
	provider := &fakeProvider{}
	retention := time.Hour
	svc := newTestService(t, db, provider.Provide, clock, retention)
	ctx := context.Background()
	a := online("aa:aa:aa:aa:aa:01", "Alpha", "192.168.1.10")
	b := online("bb:bb:bb:bb:bb:02", "Bravo", "192.168.1.11")

	provider.Set(Sample{Clients: []ObservedClient{a, b}, Available: true})
	if err := svc.Collect(ctx); err != nil {
		t.Fatalf("collect t0: %v", err)
	}
	t2 := t0.Add(2 * time.Hour)
	clock.Set(t2)
	provider.Set(Sample{Clients: []ObservedClient{b}, Available: true})
	if err := svc.Collect(ctx); err != nil {
		t.Fatalf("collect t2: %v", err)
	}

	var intervals, samples int
	if err := db.QueryRow(`SELECT COUNT(*) FROM client_history_intervals`).Scan(&intervals); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM client_history_samples`).Scan(&samples); err != nil {
		t.Fatal(err)
	}
	if intervals != 1 || samples != 1 {
		t.Fatalf("after prune at t2: intervals=%d samples=%d, want 1/1", intervals, samples)
	}
	var remainingID string
	if err := db.QueryRow(`SELECT client_id FROM client_history_intervals`).Scan(&remainingID); err != nil {
		t.Fatal(err)
	}
	if remainingID != b.ID {
		t.Fatalf("remaining interval client = %q, want open B", remainingID)
	}
	rep := reportAt(t, svc, "24h")
	if rep.SampleCount != 1 || rep.ObservedSince == nil || *rep.ObservedSince != t2.UnixMilli() {
		t.Fatalf("after prune: count=%d since=%v, want 1/%d", rep.SampleCount, rep.ObservedSince, t2.UnixMilli())
	}
	if len(rep.Clients) != 1 || rep.Clients[0].ClientID != b.ID {
		t.Fatalf("after prune clients = %+v", rep.Clients)
	}

	// Now nobody is observed: B closes at t2 and, along with everything else, ages out.
	t4 := t2.Add(2 * time.Hour)
	clock.Set(t4)
	provider.Set(Sample{Available: true})
	if err := svc.Collect(ctx); err != nil {
		t.Fatalf("collect t4: %v", err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM client_history_intervals`).Scan(&intervals); err != nil {
		t.Fatal(err)
	}
	if intervals != 0 {
		t.Fatalf("intervals after t4 prune = %d, want 0", intervals)
	}
	rep = reportAt(t, svc, "24h")
	if rep.SampleCount != 1 || rep.ObservedSince == nil || *rep.ObservedSince != t4.UnixMilli() || len(rep.Clients) != 0 {
		t.Fatalf("after t4 = %+v", rep)
	}

	// Reopening the service prunes samples older than retention relative to the new clock.
	clock.Set(t4.Add(3 * time.Hour))
	reopened, err := New(db, provider.Provide, Options{Retention: retention, Now: clock.Now})
	if err != nil {
		t.Fatalf("reopen New: %v", err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM client_history_samples`).Scan(&samples); err != nil {
		t.Fatal(err)
	}
	if samples != 0 {
		t.Fatalf("samples after reopen prune = %d, want 0", samples)
	}
	rep = reportAt(t, reopened, "24h")
	if rep.SampleCount != 0 || rep.LastSampledAt != nil || rep.ObservedSince != nil || len(rep.Buckets) != 0 || len(rep.Clients) != 0 {
		t.Fatalf("after reopen report = %+v", rep)
	}
}

func TestNormalizationSkipsOfflineAndInvalidEntries(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, 2, 8, 10, 0, 0, 0, time.UTC)
	clock := &fakeClock{t: now}
	provider := &fakeProvider{sample: Sample{Available: true, Clients: []ObservedClient{
		{ID: "  mac:AA:BB:CC:DD:EE:01  ", Name: "  Laptop\tOne  ", IP: " 192.168.1.20 ", MAC: " AA:BB:CC:DD:EE:01 ", Online: true},
		{ID: "mac:aa:bb:cc:dd:ee:01", Name: "Duplicate", Online: true},
		{ID: "ip:2001:0DB8:0:0::1", Name: "IPv6", IP: "2001:db8::1", Online: true},
		{ID: "", Name: "No ID", Online: true},
		{ID: "bad\x00id", Name: "Control", Online: true},
		{ID: "mac:not-a-mac", Name: "Malformed MAC", Online: true},
		{ID: "ip:not-an-ip", Name: "Malformed IP", Online: true},
		{ID: "mac:ff:ff:ff:ff:ff:ff", Name: "Offline", Online: false},
	}}}
	svc := newTestService(t, db, provider.Provide, clock, DefaultRetention)
	if err := svc.Collect(context.Background()); err != nil {
		t.Fatalf("collect: %v", err)
	}
	rep := reportAt(t, svc, "24h")
	if len(rep.Clients) != 2 {
		t.Fatalf("clients = %+v, want 2 normalized entries", rep.Clients)
	}
	byID := map[string]ClientSummary{}
	for _, c := range rep.Clients {
		byID[c.ClientID] = c
	}
	mac, ok := byID["mac:aa:bb:cc:dd:ee:01"]
	if !ok {
		t.Fatalf("canonical mac id missing: %+v", byID)
	}
	// The sorted duplicate last-wins entry is the second input.
	if mac.Name != "Duplicate" || mac.IP != "192.168.1.20" || mac.MAC != "AA:BB:CC:DD:EE:01" {
		t.Fatalf("mac labels = %+v", mac)
	}
	if _, ok := byID["ip:2001:db8::1"]; !ok {
		t.Fatalf("canonical ipv6 id missing: %+v", byID)
	}
	var observedCount int
	if err := db.QueryRow(`SELECT observed_count FROM client_history_samples`).Scan(&observedCount); err != nil {
		t.Fatal(err)
	}
	if observedCount != 2 {
		t.Fatalf("observed_count = %d, want 2", observedCount)
	}
}

func TestStartStopReopenAndIdempotentStop(t *testing.T) {
	db := newTestDB(t)
	provider := &fakeProvider{sample: Sample{Available: true, Clients: []ObservedClient{online("aa:aa:aa:aa:aa:01", "Alpha", "192.168.1.10")}}}
	svc, err := New(db, provider.Provide, Options{PollInterval: 10 * time.Millisecond})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	svc.Start(context.Background())
	svc.Start(context.Background()) // idempotent while running
	for provider.calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if provider.calls.Load() < 2 {
		t.Fatalf("sampler calls = %d, want >=2", provider.calls.Load())
	}
	svc.Stop()
	svc.Stop()
	time.Sleep(40 * time.Millisecond)
	stoppedAt := provider.calls.Load()
	time.Sleep(50 * time.Millisecond)
	if provider.calls.Load() != stoppedAt {
		t.Fatalf("sampler kept running after Stop: %d -> %d", stoppedAt, provider.calls.Load())
	}

	// Restart after Stop performs an immediate sample.
	svc.Start(context.Background())
	for provider.calls.Load() <= stoppedAt && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	svc.Stop()
	if provider.calls.Load() <= stoppedAt {
		t.Fatal("Start after Stop did not sample")
	}

	// A reopened service keeps the persisted history.
	reopened, err := New(db, provider.Provide, Options{PollInterval: time.Hour})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	rep, err := reopened.Report(context.Background(), "24h")
	if err != nil {
		t.Fatalf("reopen report: %v", err)
	}
	if rep.SampleCount < 2 || len(rep.Clients) != 1 || !rep.Clients[0].Online {
		t.Fatalf("reopened report = count %d clients %+v", rep.SampleCount, rep.Clients)
	}
	if rep.SampleIntervalSeconds != 3600 {
		t.Fatalf("sampleIntervalSeconds = %v, want 3600", rep.SampleIntervalSeconds)
	}
}

func TestDetailIntervalsAndBuckets(t *testing.T) {
	db := newTestDB(t)
	now := time.Date(2026, 2, 9, 12, 0, 0, 0, time.UTC)
	clock := &fakeClock{t: now.Add(-3 * time.Hour)}
	provider := &fakeProvider{}
	svc := newTestService(t, db, provider.Provide, clock, DefaultRetention)
	ctx := context.Background()
	a := online("aa:aa:aa:aa:aa:01", "Alpha", "192.168.1.10")

	for ts := now.Add(-3 * time.Hour); !ts.After(now); ts = ts.Add(30 * time.Minute) {
		clock.Set(ts)
		var clients []ObservedClient
		// Present through now-2h, absent for an hour, present for the final hour.
		if !ts.After(now.Add(-2*time.Hour)) || !ts.Before(now.Add(-time.Hour)) {
			clients = []ObservedClient{a}
		}
		provider.Set(Sample{Clients: clients, Available: true})
		if err := svc.Collect(ctx); err != nil {
			t.Fatalf("collect %s: %v", ts, err)
		}
	}
	clock.Set(now)
	detail, err := svc.Detail(ctx, a.ID, "24h")
	if err != nil {
		t.Fatalf("Detail canonical: %v", err)
	}
	if detail.ClientID != a.ID || detail.Range != "24h" || len(detail.Intervals) != 2 || len(detail.Buckets) != 48 {
		t.Fatalf("detail header = %+v intervals=%d buckets=%d", detail, len(detail.Intervals), len(detail.Buckets))
	}
	firstEnd := now.Add(-2 * time.Hour).UnixMilli()
	secondStart := now.Add(-time.Hour).UnixMilli()
	if detail.Intervals[0].Ongoing || detail.Intervals[0].Start != now.Add(-3*time.Hour).UnixMilli() || detail.Intervals[0].End != firstEnd || detail.Intervals[0].LastSeen != firstEnd {
		t.Fatalf("first interval = %+v", detail.Intervals[0])
	}
	if !detail.Intervals[1].Ongoing || detail.Intervals[1].Start != secondStart || detail.Intervals[1].End != now.UnixMilli() || detail.Intervals[1].LastSeen != now.UnixMilli() {
		t.Fatalf("second interval = %+v", detail.Intervals[1])
	}
	for i, b := range detail.Buckets {
		start := now.Add(-24*time.Hour).UnixMilli() + int64(i)*30*time.Minute.Milliseconds()
		mid := start + 15*time.Minute.Milliseconds()
		want := (mid >= detail.Intervals[0].Start && mid <= detail.Intervals[0].End) || (mid >= detail.Intervals[1].Start && mid <= detail.Intervals[1].End)
		if b.Start != start || b.Online != want {
			t.Fatalf("bucket %d = %+v mid=%d want %v", i, b, mid, want)
		}
	}
	if _, err := svc.Detail(ctx, "mac:00:00:00:00:00:99", "24h"); !errors.Is(err, ErrClientNotFound) {
		t.Fatalf("unknown client error = %v, want ErrClientNotFound", err)
	}
	if _, err := svc.Detail(ctx, "", "24h"); !errors.Is(err, ErrInvalidClientID) {
		t.Fatalf("empty id error = %v, want ErrInvalidClientID", err)
	}
	if _, err := svc.Detail(ctx, "mac:aa:bb:cc:dd:ee:01", "bogus"); !errors.Is(err, ErrInvalidRange) {
		t.Fatalf("bad range error = %v, want ErrInvalidRange", err)
	}
}
