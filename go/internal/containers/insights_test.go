package containers

import (
	"context"
	"errors"
	"math"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type insightsFakeBackend struct {
	*DisabledBackend

	mu            sync.Mutex
	snapshot      DockerSnapshot
	snapshotErr   error
	snapshotCalls int
	snapshotDelay time.Duration
	simulated     bool
}

func (f *insightsFakeBackend) Simulated() bool { return f.simulated }

func (f *insightsFakeBackend) Snapshot(ctx context.Context) (DockerSnapshot, error) {
	f.mu.Lock()
	f.snapshotCalls++
	delay := f.snapshotDelay
	snapshot := f.snapshot
	err := f.snapshotErr
	f.mu.Unlock()
	if delay > 0 {
		select {
		case <-ctx.Done():
			return DockerSnapshot{}, ctx.Err()
		case <-time.After(delay):
		}
	}
	return snapshot, err
}

func (f *insightsFakeBackend) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.snapshotCalls
}

type statsFakeBackend struct {
	*insightsFakeBackend

	mu        sync.Mutex
	values    map[string]ContainerUsageStats
	err       error
	delay     time.Duration
	block     bool
	calls     []string
	active    int
	maxActive int
}

func (f *statsFakeBackend) ContainerStats(ctx context.Context, reference string) (ContainerUsageStats, error) {
	f.mu.Lock()
	f.calls = append(f.calls, reference)
	f.active++
	if f.active > f.maxActive {
		f.maxActive = f.active
	}
	delay := f.delay
	block := f.block
	err := f.err
	values := f.values[reference]
	f.mu.Unlock()

	defer func() {
		f.mu.Lock()
		f.active--
		f.mu.Unlock()
	}()

	if block {
		<-ctx.Done()
		return ContainerUsageStats{}, ctx.Err()
	}
	if delay > 0 {
		select {
		case <-ctx.Done():
			return ContainerUsageStats{}, ctx.Err()
		case <-time.After(delay):
		}
	}
	if err != nil {
		return ContainerUsageStats{}, err
	}
	return values, nil
}

func (f *statsFakeBackend) statsCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{}, f.calls...)
}

func (f *statsFakeBackend) peakActive() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.maxActive
}

func (f *statsFakeBackend) activeNow() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.active
}

type fakeInsightsClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeInsightsClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeInsightsClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func availableSnapshot(containers []DockerContainer, images []DockerImage) DockerSnapshot {
	return DockerSnapshot{
		Engine: DockerEngineInfo{
			Available: true,
			Engine:    "podman",
		},
		Containers: containers,
		Images:     images,
	}
}

func TestInsightsReportCountsAndStatsAggregation(t *testing.T) {
	snapshot := availableSnapshot([]DockerContainer{
		{ID: "c1", Name: "app-1", Image: "app:latest", imageID: "sha256:img1", State: StateRunning, Health: HealthHealthy, CPUPercent: Ptr(99.0), MemoryBytes: Ptr(int64(999))},
		{ID: "c2", Name: "app-2", Image: "app:latest", imageID: "sha256:img1", State: StateRunning, Health: HealthHealthy, CPUPercent: Ptr(2.25), MemoryBytes: Ptr(int64(20))},
		{ID: "c3", Name: "db", Image: "db:latest", imageID: "sha256:img2", State: StateRunning, Health: HealthUnhealthy, CPUPercent: Ptr(77.0), MemoryBytes: Ptr(int64(999))},
		{ID: "c4", Name: "idle", Image: "idle:latest", State: StateExited, Health: HealthNone},
		{ID: "c5", Name: "new", Image: "new:latest", State: StateCreated, Health: HealthNone},
		{ID: "c6", Name: "dead", Image: "gone:latest", State: StateDead, Health: HealthNone},
		{ID: "c7", Name: "paused", Image: "paused:latest", State: StatePaused, Health: HealthNone},
		{ID: "c8", Name: "restarting", Image: "restarting:latest", State: StateRestarting, Health: HealthNone},
		{ID: "c9", Name: "unknown", Image: "unknown:latest", State: StateUnknown, Health: HealthNone},
	}, []DockerImage{
		{ID: "sha256:img1", RepoTags: []string{"app:latest"}},
		{ID: "sha256:img2", RepoTags: []string{"db:latest"}},
		{ID: "sha256:img3", RepoTags: []string{"idle:latest"}},
		{ID: "sha256:img4", RepoTags: []string{"new:latest"}},
		{ID: "sha256:img5", RepoTags: []string{"paused:latest"}},
		{ID: "sha256:img6", RepoTags: []string{"unused:latest"}},
	})
	base := &insightsFakeBackend{DisabledBackend: &DisabledBackend{}, snapshot: snapshot}
	stats := &statsFakeBackend{
		insightsFakeBackend: base,
		values: map[string]ContainerUsageStats{
			"c1": {CPUPercent: Ptr(10.5), MemoryBytes: Ptr(int64(100)), NetworkRxBytes: Ptr(int64(1000)), NetworkTxBytes: Ptr(int64(100))},
			"c2": {MemoryBytes: Ptr(int64(200)), NetworkRxBytes: Ptr(int64(500)), NetworkTxBytes: Ptr(int64(50))},
			"c3": {CPUPercent: Ptr(5.0), MemoryBytes: Ptr(int64(0)), NetworkRxBytes: Ptr(int64(400)), NetworkTxBytes: Ptr(int64(40))},
		},
	}
	clock := &fakeInsightsClock{now: time.UnixMilli(1_700_000_000_000)}
	service := NewInsightsService(stats, ComposeInsightsFunc(func(context.Context) (ComposeInsightCounts, error) {
		return ComposeInsightCounts{Available: true, Running: 2, Abnormal: 1}, nil
	}))
	service.now = clock.Now

	data, err := service.Get(context.Background())
	if err != nil {
		t.Fatalf("insights: %v", err)
	}
	if !data.Engine.Available || data.Simulated || data.GeneratedAt != clock.Now().UnixMilli() {
		t.Fatalf("unexpected metadata: %+v", data)
	}
	if data.SampleIntervalMs != InsightsSampleInterval.Milliseconds() || data.RetentionMs != InsightsRetention.Milliseconds() {
		t.Fatalf("unexpected bounds metadata: %+v", data)
	}
	wantContainers := ContainerInsightCounts{Total: 9, Running: 3, Error: 4, Stopped: 2, Unused: 1}
	if data.Report.Containers != wantContainers {
		t.Fatalf("containers report = %+v, want %+v", data.Report.Containers, wantContainers)
	}
	wantImages := ImageInsightCounts{Total: 6, Used: 5, Unused: 1}
	if data.Report.Images != wantImages {
		t.Fatalf("images report = %+v, want %+v", data.Report.Images, wantImages)
	}
	if data.Report.Compose != (ComposeInsightCounts{Available: true, Running: 2, Abnormal: 1}) {
		t.Fatalf("compose report = %+v", data.Report.Compose)
	}
	if len(data.Series) != 1 {
		t.Fatalf("series length = %d, want 1", len(data.Series))
	}
	point := data.Series[0]
	if point.CPUPercent != 17.75 || point.MemoryBytes != 300 {
		t.Fatalf("aggregate point = cpu %v memory %d, want 17.75 / 300", point.CPUPercent, point.MemoryBytes)
	}
	if point.NetworkRxBytes == nil || *point.NetworkRxBytes != 1900 || point.NetworkTxBytes == nil || *point.NetworkTxBytes != 190 {
		t.Fatalf("network aggregate = rx %v tx %v, want 1900 / 190", point.NetworkRxBytes, point.NetworkTxBytes)
	}
	calls := stats.statsCalls()
	sort.Strings(calls)
	if len(calls) != 3 || calls[0] != "c1" || calls[1] != "c2" || calls[2] != "c3" {
		t.Fatalf("stats must be requested for running containers only, got %v", calls)
	}

	// Calls inside the sample interval reuse the cache without touching either the engine or stats.
	clock.Advance(5 * time.Second)
	cached, err := service.Get(context.Background())
	if err != nil {
		t.Fatalf("cached insights: %v", err)
	}
	if base.calls() != 1 || len(stats.statsCalls()) != 3 || len(cached.Series) != 1 || cached.GeneratedAt != data.GeneratedAt {
		t.Fatalf("expected throttled cached response: snapshots=%d stats=%d series=%d", base.calls(), len(stats.statsCalls()), len(cached.Series))
	}

	// At the interval boundary a new sample is appended.
	clock.Advance(5 * time.Second)
	next, err := service.Get(context.Background())
	if err != nil {
		t.Fatalf("next insights: %v", err)
	}
	if base.calls() != 2 || len(next.Series) != 2 || next.Series[1].Timestamp != clock.Now().UnixMilli() {
		t.Fatalf("expected second sample at boundary: snapshots=%d series=%+v", base.calls(), next.Series)
	}
}

func TestInsightsPodmanCumulativeCPUDeltaAcrossSamples(t *testing.T) {
	snapshot := availableSnapshot([]DockerContainer{
		{ID: "busy", Name: "busy", Image: "alpine", imageID: "sha256:img", State: StateRunning, Health: HealthNone, CPUPercent: Ptr(0.0)},
	}, []DockerImage{{ID: "sha256:img", RepoTags: []string{"alpine:latest"}}})
	base := &insightsFakeBackend{DisabledBackend: &DisabledBackend{}, snapshot: snapshot}
	total := int64(1_000_000_000)
	stats := &statsFakeBackend{
		insightsFakeBackend: base,
		values: map[string]ContainerUsageStats{
			"busy": {CPUTotalUsage: &total, MemoryBytes: Ptr(int64(1024))},
		},
	}
	clock := &fakeInsightsClock{now: time.UnixMilli(1_700_000_000_000)}
	service := NewInsightsService(stats, nil)
	service.now = clock.Now

	first, err := service.Get(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if first.Series[0].CPUPercent != 0 {
		t.Fatalf("first Podman sample has no prior counter and must fall back to snapshot, got %v", first.Series[0].CPUPercent)
	}
	clock.Advance(10 * time.Second)
	stats.mu.Lock()
	stats.values["busy"] = ContainerUsageStats{CPUTotalUsage: Ptr(int64(11_000_000_000)), MemoryBytes: Ptr(int64(2048))}
	stats.mu.Unlock()
	second, err := service.Get(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	point := second.Series[len(second.Series)-1]
	if math.Abs(point.CPUPercent-100) > 0.001 {
		t.Fatalf("Podman cumulative CPU delta over 10s = %v%%, want 100%%", point.CPUPercent)
	}
	if point.MemoryBytes != 2048 {
		t.Fatalf("memory = %d, want 2048", point.MemoryBytes)
	}
	if point.NetworkRxBytes != nil || point.NetworkTxBytes != nil {
		t.Fatalf("missing Podman network data must remain null, got %v/%v", point.NetworkRxBytes, point.NetworkTxBytes)
	}
}

func TestInsightsLiveZeroContainersReportsZerosWithoutFakeNetwork(t *testing.T) {
	base := &insightsFakeBackend{DisabledBackend: &DisabledBackend{}, snapshot: availableSnapshot(nil, nil)}
	service := NewInsightsService(base, ComposeInsightsFunc(func(context.Context) (ComposeInsightCounts, error) {
		return ComposeInsightCounts{Available: true}, nil
	}))
	fixed := time.UnixMilli(1_700_000_000_000)
	service.now = func() time.Time { return fixed }

	data, err := service.Get(context.Background())
	if err != nil {
		t.Fatalf("insights: %v", err)
	}
	if !data.Engine.Available || data.Simulated {
		t.Fatalf("zero-container live engine must stay available and non-simulated: %+v", data.Engine)
	}
	if data.Report.Containers != (ContainerInsightCounts{}) || data.Report.Images != (ImageInsightCounts{}) || data.Report.Compose != (ComposeInsightCounts{Available: true}) {
		t.Fatalf("unexpected zero report: %+v", data.Report)
	}
	if len(data.Series) != 1 {
		t.Fatalf("series length = %d, want 1", len(data.Series))
	}
	point := data.Series[0]
	if point.CPUPercent != 0 || point.MemoryBytes != 0 || point.NetworkRxBytes != nil || point.NetworkTxBytes != nil {
		t.Fatalf("zero-container point must use real zero CPU/memory and nil network: %+v", point)
	}
}

func TestInsightsUnavailableEngineAndCompose(t *testing.T) {
	// Disabled engine reports zeros and never trusts compose data.
	service := NewInsightsService(NewDisabledBackend(), ComposeInsightsFunc(func(context.Context) (ComposeInsightCounts, error) {
		return ComposeInsightCounts{Available: true, Running: 9, Abnormal: 9}, nil
	}))
	data, err := service.Get(context.Background())
	if err != nil {
		t.Fatalf("disabled insights: %v", err)
	}
	if data.Engine.Available || data.Engine.Engine != "disabled" {
		t.Fatalf("expected unavailable disabled engine: %+v", data.Engine)
	}
	if data.Report.Containers != (ContainerInsightCounts{}) || data.Report.Images != (ImageInsightCounts{}) {
		t.Fatalf("unavailable engine must report zero counts: %+v", data.Report)
	}
	if data.Report.Compose != (ComposeInsightCounts{}) {
		t.Fatalf("compose must be unavailable when the engine is unavailable: %+v", data.Report.Compose)
	}
	if data.Series == nil || len(data.Series) != 0 {
		t.Fatalf("unavailable engine must not invent samples: %#v", data.Series)
	}

	// A reachable engine with an unreachable Compose provider reports compose unavailable,
	// while container and image counts remain available.
	base := &insightsFakeBackend{DisabledBackend: &DisabledBackend{}, snapshot: availableSnapshot(nil, nil)}
	service = NewInsightsService(base, ComposeInsightsFunc(func(context.Context) (ComposeInsightCounts, error) {
		return ComposeInsightCounts{}, errors.New("stacks unavailable")
	}))
	data, err = service.Get(context.Background())
	if err != nil {
		t.Fatalf("compose failure must not fail insights: %v", err)
	}
	if data.Report.Compose.Available || data.Report.Compose.Running != 0 || data.Report.Compose.Abnormal != 0 {
		t.Fatalf("unexpected unavailable compose report: %+v", data.Report.Compose)
	}
}

func TestInsightsStatsFallbackAndPartialNetwork(t *testing.T) {
	snapshot := availableSnapshot([]DockerContainer{
		{ID: "c1", Name: "fallback", Image: "app:latest", State: StateRunning, CPUPercent: Ptr(3.5), MemoryBytes: Ptr(int64(4096))},
		{ID: "c2", Name: "partial", Image: "app:latest", State: StateRunning, CPUPercent: Ptr(1.5), MemoryBytes: Ptr(int64(1024))},
	}, nil)
	base := &insightsFakeBackend{DisabledBackend: &DisabledBackend{}, snapshot: snapshot}
	// c1 fails stats entirely; c2 succeeds without a networks map. Full network coverage is
	// therefore unavailable and must be null, not zero or a one-container partial total.
	failingOne := &partialStatsBackend{
		insightsFakeBackend: base,
		values: map[string]ContainerUsageStats{
			"c2": {CPUPercent: Ptr(2.5), MemoryBytes: Ptr(int64(2048))},
		},
		failID: "c1",
	}
	service := NewInsightsService(failingOne, nil)
	data, err := service.Get(context.Background())
	if err != nil {
		t.Fatalf("insights: %v", err)
	}
	point := data.Series[0]
	if point.CPUPercent != 6.0 || point.MemoryBytes != 6144 {
		t.Fatalf("fallback aggregate = cpu %v memory %d, want 6 / 6144", point.CPUPercent, point.MemoryBytes)
	}
	if point.NetworkRxBytes != nil || point.NetworkTxBytes != nil {
		t.Fatalf("partial network coverage must remain null: rx %v tx %v", point.NetworkRxBytes, point.NetworkTxBytes)
	}
}

type partialStatsBackend struct {
	*insightsFakeBackend
	values map[string]ContainerUsageStats
	failID string
}

func (p *partialStatsBackend) ContainerStats(_ context.Context, reference string) (ContainerUsageStats, error) {
	if reference == p.failID {
		return ContainerUsageStats{}, errors.New("stats unavailable")
	}
	return p.values[reference], nil
}

func TestInsightsDemoNetworkIsFlaggedSimulated(t *testing.T) {
	snapshot := availableSnapshot([]DockerContainer{
		{ID: "c1", Name: "app", Image: "app:latest", State: StateRunning, CPUPercent: Ptr(2.0), MemoryBytes: Ptr(int64(1000))},
	}, []DockerImage{{ID: "sha256:img", RepoTags: []string{"app:latest"}}})
	snapshot.Engine.Simulated = true
	snapshot.Engine.Engine = "simulated"
	base := &insightsFakeBackend{DisabledBackend: &DisabledBackend{}, snapshot: snapshot, simulated: true}
	clock := &fakeInsightsClock{now: time.UnixMilli(1_700_000_000_000)}
	service := NewInsightsService(base, nil)
	service.now = clock.Now

	first, err := service.Get(context.Background())
	if err != nil {
		t.Fatalf("demo insights: %v", err)
	}
	if !first.Simulated || !first.Engine.Simulated {
		t.Fatalf("demo data must be flagged simulated: %+v", first)
	}
	if len(first.Series) != 1 || first.Series[0].NetworkRxBytes == nil || first.Series[0].NetworkTxBytes == nil {
		t.Fatalf("demo network counters should be populated and flagged: %+v", first.Series)
	}
	firstRx := *first.Series[0].NetworkRxBytes
	clock.Advance(InsightsSampleInterval)
	second, err := service.Get(context.Background())
	if err != nil {
		t.Fatalf("second demo insights: %v", err)
	}
	if len(second.Series) != 2 || second.Series[1].NetworkRxBytes == nil || *second.Series[1].NetworkRxBytes <= firstRx {
		t.Fatalf("demo network counters should grow monotonically: %+v", second.Series)
	}
}

func TestInsightsRingBoundsAndRetention(t *testing.T) {
	ring := newInsightRing(3)
	for ts := int64(1); ts <= 5; ts++ {
		ring.Push(ContainerInsightPoint{Timestamp: ts}, 0)
	}
	points := ring.Snapshot(0)
	if len(points) != 3 || points[0].Timestamp != 3 || points[1].Timestamp != 4 || points[2].Timestamp != 5 {
		t.Fatalf("ring overflow must keep newest points in order: %+v", points)
	}
	ring.Push(ContainerInsightPoint{Timestamp: 100}, 50)
	points = ring.Snapshot(50)
	if len(points) != 1 || points[0].Timestamp != 100 {
		t.Fatalf("ring must prune points older than the retention cutoff: %+v", points)
	}

	// Exercise the endpoint sampler across the full retention window.
	base := &insightsFakeBackend{DisabledBackend: &DisabledBackend{}, snapshot: availableSnapshot(nil, nil)}
	clock := &fakeInsightsClock{now: time.UnixMilli(1_700_000_000_000)}
	service := NewInsightsService(base, nil)
	service.now = clock.Now
	steps := InsightsMaxSamples + 25
	var data ContainerInsightsData
	for i := 0; i < steps; i++ {
		if i > 0 {
			clock.Advance(InsightsSampleInterval)
		}
		var err error
		data, err = service.Get(context.Background())
		if err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
	}
	if len(data.Series) != InsightsMaxSamples {
		t.Fatalf("series length = %d, want bounded %d", len(data.Series), InsightsMaxSamples)
	}
	oldest := clock.Now().Add(-InsightsRetention).UnixMilli()
	newest := clock.Now().UnixMilli()
	if data.Series[0].Timestamp != oldest || data.Series[len(data.Series)-1].Timestamp != newest {
		t.Fatalf("retention window mismatch: first=%d oldest=%d last=%d newest=%d", data.Series[0].Timestamp, oldest, data.Series[len(data.Series)-1].Timestamp, newest)
	}
}

func TestInsightsConcurrentCallsShareOneSample(t *testing.T) {
	base := &insightsFakeBackend{
		DisabledBackend: &DisabledBackend{},
		snapshot:        availableSnapshot(nil, nil),
		snapshotDelay:   20 * time.Millisecond,
	}
	service := NewInsightsService(base, nil)
	const callers = 16
	var wg sync.WaitGroup
	var failures atomic.Int32
	start := make(chan struct{})
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			data, err := service.Get(context.Background())
			if err != nil || len(data.Series) != 1 {
				failures.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if failures.Load() != 0 {
		t.Fatalf("%d concurrent callers did not receive the sampled response", failures.Load())
	}
	if base.calls() != 1 {
		t.Fatalf("concurrent endpoint calls took %d snapshots, want 1", base.calls())
	}
}

func TestInsightsStatsWorkerBoundAndTimeout(t *testing.T) {
	containers := make([]DockerContainer, 8)
	for i := range containers {
		containers[i] = DockerContainer{
			ID:          "c" + string(rune('0'+i)),
			Name:        "app",
			Image:       "app:latest",
			State:       StateRunning,
			CPUPercent:  Ptr(1.0),
			MemoryBytes: Ptr(int64(10)),
		}
	}
	base := &insightsFakeBackend{DisabledBackend: &DisabledBackend{}, snapshot: availableSnapshot(containers, nil)}
	stats := &statsFakeBackend{
		insightsFakeBackend: base,
		values: map[string]ContainerUsageStats{
			"c0": {CPUPercent: Ptr(2.0), MemoryBytes: Ptr(int64(1))},
		},
		delay: 5 * time.Millisecond,
	}
	service := NewInsightsService(stats, nil)
	service.workers = 2
	service.statsTimeout = 2 * time.Second
	data, err := service.Get(context.Background())
	if err != nil {
		t.Fatalf("insights: %v", err)
	}
	if len(stats.statsCalls()) != len(containers) {
		t.Fatalf("stats calls = %d, want %d", len(stats.statsCalls()), len(containers))
	}
	if stats.peakActive() > 2 {
		t.Fatalf("stats concurrency = %d, must be capped at 2", stats.peakActive())
	}
	if data.Series[0].CPUPercent != 9.0 {
		t.Fatalf("expected one stats override plus seven snapshot fallbacks, got %v", data.Series[0].CPUPercent)
	}

	// A blocked stats provider is cancelled by the stats budget; snapshot fallback is used
	// and Get waits for all workers to exit, so no goroutines outlive the request.
	base2 := &insightsFakeBackend{DisabledBackend: &DisabledBackend{}, snapshot: availableSnapshot(containers, nil)}
	blocked := &statsFakeBackend{insightsFakeBackend: base2, block: true}
	service2 := NewInsightsService(blocked, nil)
	service2.workers = 2
	service2.statsTimeout = 30 * time.Millisecond
	start := time.Now()
	data, err = service2.Get(context.Background())
	if err != nil {
		t.Fatalf("timeout insights: %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("stats timeout did not bound the request: %v", elapsed)
	}
	if len(blocked.statsCalls()) > 2 || blocked.peakActive() > 2 || blocked.activeNow() != 0 {
		t.Fatalf("workers must stop at the timeout: calls=%d peak=%d active=%d", len(blocked.statsCalls()), blocked.peakActive(), blocked.activeNow())
	}
	if data.Series[0].CPUPercent != 8.0 || data.Series[0].MemoryBytes != 80 {
		t.Fatalf("timed-out stats should fall back to snapshot usage: %+v", data.Series[0])
	}
}
