package containers

import (
	"context"
	"math"
	"strings"
	"sync"
	"time"

	"vantage/internal/model"
)

const (
	InsightsSampleInterval = 10 * time.Second
	InsightsRetention      = 6 * time.Hour
	InsightsMaxSamples     = int(InsightsRetention/InsightsSampleInterval) + 1

	insightsStatsWorkers   = 4
	insightsStatsTimeout   = 4 * time.Second
	insightsComposeTimeout = 3 * time.Second
)

// ContainerInsightCounts partitions container states for the summary report.
// Error can overlap running when a running container reports unhealthy health.
type ContainerInsightCounts struct {
	Total   int `json:"total"`
	Running int `json:"running"`
	Error   int `json:"error"`
	Stopped int `json:"stopped"`
	Unused  int `json:"unused"`
}

type ImageInsightCounts struct {
	Total  int `json:"total"`
	Used   int `json:"used"`
	Unused int `json:"unused"`
}

type ComposeInsightCounts struct {
	Available bool `json:"available"`
	Running   int  `json:"running"`
	Abnormal  int  `json:"abnormal"`
}

type ContainerInsightsReport struct {
	Containers ContainerInsightCounts `json:"containers"`
	Images     ImageInsightCounts     `json:"images"`
	Compose    ComposeInsightCounts   `json:"compose"`
}

// ContainerInsightPoint is one aggregated sample. Network counters are
// cumulative and stay null when no running container reported network usage.
type ContainerInsightPoint struct {
	Timestamp      int64   `json:"timestamp"`
	CPUPercent     float64 `json:"cpuPercent"`
	MemoryBytes    int64   `json:"memoryBytes"`
	NetworkRxBytes *int64  `json:"networkRxBytes"`
	NetworkTxBytes *int64  `json:"networkTxBytes"`
}

type ContainerInsightsData struct {
	Engine           DockerEngineInfo        `json:"engine"`
	Simulated        bool                    `json:"simulated"`
	GeneratedAt      int64                   `json:"generatedAt"`
	SampleIntervalMs int64                   `json:"sampleIntervalMs"`
	RetentionMs      int64                   `json:"retentionMs"`
	Report           ContainerInsightsReport `json:"report"`
	Series           []ContainerInsightPoint `json:"series"`
}

// ContainerUsageStats is the subset of one container's live stats used by the
// insights sampler. Nil pointers mean the engine did not report that metric.
type ContainerUsageStats struct {
	CPUPercent *float64
	// CPUTotalUsage is cumulative container CPU time in nanoseconds. Podman's
	// non-streaming REST stats report total_usage without a usable pre-sample,
	// so insights computes utilization from consecutive samples.
	CPUTotalUsage  *int64
	MemoryBytes    *int64
	NetworkRxBytes *int64
	NetworkTxBytes *int64
}

type cpuUsageSample struct {
	total int64
	at    time.Time
}

// ContainerStatsProvider is implemented by live backends that can read
// per-container stats. Backends without it fall back to snapshot usage fields.
type ContainerStatsProvider interface {
	ContainerStats(ctx context.Context, reference string) (ContainerUsageStats, error)
}

// ComposeInsightsProvider supplies Compose summary counts from an existing
// stack source. Returning an error or Available=false is reported as unavailable.
type ComposeInsightsProvider interface {
	ComposeInsights(ctx context.Context) (ComposeInsightCounts, error)
}

type ComposeInsightsFunc func(context.Context) (ComposeInsightCounts, error)

func (f ComposeInsightsFunc) ComposeInsights(ctx context.Context) (ComposeInsightCounts, error) {
	if f == nil {
		return ComposeInsightCounts{Available: false}, nil
	}
	return f(ctx)
}

// InsightsService samples on demand rather than running a background goroutine.
// The sample lock keeps concurrent endpoint calls from stampeding the engine,
// while the state lock only guards the cached response and bounded ring.
type InsightsService struct {
	backend        Backend
	compose        ComposeInsightsProvider
	interval       time.Duration
	retention      time.Duration
	now            func() time.Time
	workers        int
	statsTimeout   time.Duration
	composeTimeout time.Duration

	sampleMu sync.Mutex

	mu        sync.Mutex
	ring      *insightRing
	cached    ContainerInsightsData
	sampledAt time.Time
	hasSample bool
	prevCPU   map[string]cpuUsageSample

	simNet simulatedNetwork
}

type simulatedNetwork struct {
	rx          int64
	tx          int64
	initialized bool
	at          time.Time
}

func NewInsightsService(backend Backend, compose ComposeInsightsProvider) *InsightsService {
	if backend == nil {
		backend = NewDisabledBackend()
	}
	return &InsightsService{
		backend:        backend,
		compose:        compose,
		interval:       InsightsSampleInterval,
		retention:      InsightsRetention,
		now:            time.Now,
		workers:        insightsStatsWorkers,
		statsTimeout:   insightsStatsTimeout,
		composeTimeout: insightsComposeTimeout,
		ring:           newInsightRing(InsightsMaxSamples),
		prevCPU:        map[string]cpuUsageSample{},
	}
}

func cloneInsightsData(in ContainerInsightsData) ContainerInsightsData {
	out := in
	out.Series = make([]ContainerInsightPoint, len(in.Series))
	copy(out.Series, in.Series)
	return out
}

// Get returns the latest report and ring history. A new engine sample is taken
// only when the interval has elapsed since the previous successful sample.
func (s *InsightsService) Get(ctx context.Context) (ContainerInsightsData, error) {
	s.sampleMu.Lock()
	defer s.sampleMu.Unlock()

	now := s.now()
	s.mu.Lock()
	if s.hasSample && now.Sub(s.sampledAt) < s.interval {
		out := cloneInsightsData(s.cached)
		s.mu.Unlock()
		return out, nil
	}
	s.mu.Unlock()

	snapshot, err := s.backend.Snapshot(ctx)
	if err != nil {
		return ContainerInsightsData{}, err
	}
	if err := ctx.Err(); err != nil {
		return ContainerInsightsData{}, err
	}

	aggregate := s.collectRunningUsage(ctx, snapshot, now)
	if err := ctx.Err(); err != nil {
		return ContainerInsightsData{}, err
	}

	compose := ComposeInsightCounts{Available: false}
	if snapshot.Engine.Available && s.compose != nil {
		composeCtx, cancel := context.WithTimeout(ctx, s.composeTimeout)
		counts, composeErr := s.compose.ComposeInsights(composeCtx)
		cancel()
		if composeErr == nil && counts.Available {
			compose = counts
		}
	}
	if err := ctx.Err(); err != nil {
		return ContainerInsightsData{}, err
	}

	simulated := s.backend.Simulated() || snapshot.Engine.Simulated
	result := ContainerInsightsData{
		Engine:           snapshot.Engine,
		Simulated:        simulated,
		GeneratedAt:      now.UnixMilli(),
		SampleIntervalMs: s.interval.Milliseconds(),
		RetentionMs:      s.retention.Milliseconds(),
		Report: ContainerInsightsReport{
			Containers: computeContainerCounts(snapshot.Containers),
			Images:     computeImageCounts(snapshot),
			Compose:    compose,
		},
	}

	s.mu.Lock()
	cutoff := now.Add(-s.retention).UnixMilli()
	if snapshot.Engine.Available {
		point := ContainerInsightPoint{
			Timestamp:      now.UnixMilli(),
			CPUPercent:     aggregate.cpuPercent,
			MemoryBytes:    aggregate.memoryBytes,
			NetworkRxBytes: aggregate.networkRx,
			NetworkTxBytes: aggregate.networkTx,
		}
		if s.backend.Simulated() {
			point.NetworkRxBytes, point.NetworkTxBytes = s.simulatedNetwork(now, aggregate.cpuPercent, aggregate.running)
		}
		s.ring.Push(point, cutoff)
	}
	result.Series = s.ring.Snapshot(cutoff)
	s.cached = cloneInsightsData(result)
	s.sampledAt = now
	s.hasSample = true
	s.mu.Unlock()

	return cloneInsightsData(result), nil
}

// ContainerInsightsForUser keeps the engine endpoint visible only to admins,
// matching the container inventory endpoint's redaction rules.
func ContainerInsightsForUser(data ContainerInsightsData, user *model.SessionUser) ContainerInsightsData {
	if isAdmin(user) {
		return data
	}
	data.Engine.Endpoint = ""
	return data
}

type usageAggregate struct {
	running     int
	cpuPercent  float64
	memoryBytes int64
	networkRx   *int64
	networkTx   *int64
}

func (s *InsightsService) collectRunningUsage(ctx context.Context, snapshot DockerSnapshot, now time.Time) usageAggregate {
	running := make([]DockerContainer, 0, len(snapshot.Containers))
	for _, container := range snapshot.Containers {
		if container.State == StateRunning {
			running = append(running, container)
		}
	}
	stats := make([]ContainerUsageStats, len(running))
	if provider, ok := s.backend.(ContainerStatsProvider); ok && len(running) > 0 {
		workers := s.workers
		if workers < 1 {
			workers = 1
		}
		if workers > len(running) {
			workers = len(running)
		}
		statsCtx, cancel := context.WithTimeout(ctx, s.statsTimeout)
		defer cancel()

		jobs := make(chan int)
		var wg sync.WaitGroup
		wg.Add(workers)
		for worker := 0; worker < workers; worker++ {
			go func() {
				defer wg.Done()
				for {
					select {
					case <-statsCtx.Done():
						return
					case index, ok := <-jobs:
						if !ok {
							return
						}
						if values, err := provider.ContainerStats(statsCtx, running[index].ID); err == nil {
							stats[index] = values
						}
					}
				}
			}()
		}

	dispatch:
		for index := range running {
			select {
			case jobs <- index:
			case <-statsCtx.Done():
				break dispatch
			}
		}
		close(jobs)
		wg.Wait()
	}

	aggregate := usageAggregate{running: len(running)}
	if s.prevCPU == nil {
		s.prevCPU = map[string]cpuUsageSample{}
	}
	seen := make(map[string]bool, len(running))
	var rxTotal, txTotal int64
	rxKnown, txKnown := 0, 0
	for index, container := range running {
		values := stats[index]
		seen[container.ID] = true
		cpu := values.CPUPercent
		if values.CPUTotalUsage != nil && *values.CPUTotalUsage >= 0 {
			current := cpuUsageSample{total: *values.CPUTotalUsage, at: now}
			if cpu == nil {
				if previous, ok := s.prevCPU[container.ID]; ok && now.After(previous.at) && current.total >= previous.total {
					elapsedNs := float64(now.Sub(previous.at).Nanoseconds())
					deltaNs := float64(current.total - previous.total)
					if elapsedNs > 0 {
						percent := deltaNs / elapsedNs * 100
						if percent >= 0 && !math.IsNaN(percent) && !math.IsInf(percent, 0) {
							cpu = &percent
						}
					}
				}
			}
			s.prevCPU[container.ID] = current
		}
		if cpu == nil {
			cpu = container.CPUPercent
		}
		if cpu != nil && *cpu >= 0 && !math.IsNaN(*cpu) && !math.IsInf(*cpu, 0) {
			aggregate.cpuPercent += *cpu
		}
		memory := values.MemoryBytes
		if memory == nil {
			memory = container.MemoryBytes
		}
		if memory != nil && *memory >= 0 {
			aggregate.memoryBytes += *memory
		}
		if values.NetworkRxBytes != nil && *values.NetworkRxBytes >= 0 {
			rxTotal += *values.NetworkRxBytes
			rxKnown++
		}
		if values.NetworkTxBytes != nil && *values.NetworkTxBytes >= 0 {
			txTotal += *values.NetworkTxBytes
			txKnown++
		}
	}
	for id := range s.prevCPU {
		if !seen[id] {
			delete(s.prevCPU, id)
		}
	}
	if len(running) > 0 && rxKnown == len(running) {
		aggregate.networkRx = &rxTotal
	}
	if len(running) > 0 && txKnown == len(running) {
		aggregate.networkTx = &txTotal
	}
	return aggregate
}

// simulatedNetwork provides clearly flagged demo-only cumulative counters so
// the network chart has shape without attributing fake values to a live engine.
func (s *InsightsService) simulatedNetwork(now time.Time, cpuPercent float64, running int) (*int64, *int64) {
	if running == 0 {
		return nil, nil
	}
	state := &s.simNet
	if !state.initialized {
		state.rx = 112*mib + int64(math.Round(cpuPercent*float64(mib)))
		state.tx = 28*mib + int64(math.Round(cpuPercent*float64(mib)/2))
		state.initialized = true
		state.at = now
	} else if elapsed := now.Sub(state.at).Seconds(); elapsed > 0 {
		state.rx += int64(elapsed * (256*1024 + cpuPercent*24*1024))
		state.tx += int64(elapsed * (96*1024 + cpuPercent*8*1024))
		state.at = now
	}
	rx, tx := state.rx, state.tx
	return &rx, &tx
}

func computeContainerCounts(containers []DockerContainer) ContainerInsightCounts {
	var counts ContainerInsightCounts
	for _, container := range containers {
		counts.Total++
		isError := container.Health == HealthUnhealthy ||
			container.State == StateDead ||
			container.State == StateRestarting ||
			container.State == StateRemoving ||
			container.State == StateUnknown
		if isError {
			counts.Error++
		}
		switch container.State {
		case StateRunning:
			counts.Running++
		case StateExited, StateStopped, StatePaused:
			if !isError {
				counts.Stopped++
			}
		case StateCreated:
			counts.Unused++
		}
	}
	return counts
}

func imageTagKey(reference string) string {
	reference = strings.TrimSpace(reference)
	if reference == "" || strings.Contains(reference, "@") {
		return reference
	}
	if strings.LastIndex(reference, ":") > strings.LastIndex(reference, "/") {
		return reference
	}
	return reference + ":latest"
}

func computeImageCounts(snapshot DockerSnapshot) ImageInsightCounts {
	counts := ImageInsightCounts{Total: len(snapshot.Images)}
	byID := make(map[string]int, len(snapshot.Images))
	byTag := make(map[string]int, len(snapshot.Images))
	for index, image := range snapshot.Images {
		if image.ID != "" {
			byID[image.ID] = index
		}
		for _, tag := range image.RepoTags {
			if tag == "" {
				continue
			}
			byTag[tag] = index
			byTag[imageTagKey(tag)] = index
		}
	}
	used := make([]bool, len(snapshot.Images))
	for _, container := range snapshot.Containers {
		if container.imageID != "" {
			if index, ok := byID[container.imageID]; ok {
				used[index] = true
				continue
			}
		}
		if container.Image != "" {
			if index, ok := byID[container.Image]; ok {
				used[index] = true
				continue
			}
			if index, ok := byTag[container.Image]; ok {
				used[index] = true
				continue
			}
			if index, ok := byTag[imageTagKey(container.Image)]; ok {
				used[index] = true
			}
		}
	}
	for _, isUsed := range used {
		if isUsed {
			counts.Used++
		}
	}
	counts.Unused = counts.Total - counts.Used
	return counts
}

// insightRing is a fixed-capacity FIFO ring with time-window pruning. It is not
// internally synchronized; InsightsService guards it with mu.
type insightRing struct {
	buf   []ContainerInsightPoint
	head  int
	count int
}

func newInsightRing(capacity int) *insightRing {
	if capacity < 1 {
		capacity = 1
	}
	return &insightRing{buf: make([]ContainerInsightPoint, capacity), count: 0}
}

func (r *insightRing) prune(cutoff int64) {
	for r.count > 0 {
		oldest := r.buf[r.head]
		if oldest.Timestamp >= cutoff {
			break
		}
		r.head = (r.head + 1) % len(r.buf)
		r.count--
	}
}

func (r *insightRing) Push(point ContainerInsightPoint, cutoff int64) {
	r.prune(cutoff)
	if r.count == len(r.buf) {
		r.head = (r.head + 1) % len(r.buf)
		r.count--
	}
	index := (r.head + r.count) % len(r.buf)
	r.buf[index] = point
	r.count++
}

func (r *insightRing) Snapshot(cutoff int64) []ContainerInsightPoint {
	r.prune(cutoff)
	out := make([]ContainerInsightPoint, 0, r.count)
	for offset := 0; offset < r.count; offset++ {
		out = append(out, r.buf[(r.head+offset)%len(r.buf)])
	}
	return out
}
