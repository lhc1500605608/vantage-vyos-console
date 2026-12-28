package guard

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"vantage/internal/vyos"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type fakeBackend struct {
	mu                sync.Mutex
	current           string
	applyFingerprint  string
	loadFingerprint   string
	restoreOnLoad     bool
	applyErr          error
	applyErrSetsState bool
	loadErr           error
	loadFailures      int
	confirmErr        error
	confirmFailures   int
	saveErr           error
	saveFailures      int
	events            []string
	applyCalls        int
	loadCalls         int
	confirmCalls      int
	saveCalls         int
	lastChanges       []vyos.Change
	lastConfirmMin    int
	lastLoadPath      string
	appliedCommands   map[string]string
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{current: "fp-pre", applyFingerprint: "fp-post", loadFingerprint: "fp-pre", restoreOnLoad: true}
}

func (b *fakeBackend) setCurrent(fp string) {
	b.mu.Lock()
	b.current = fp
	b.mu.Unlock()
}

func (b *fakeBackend) setLoadFingerprint(fp string) {
	b.mu.Lock()
	b.loadFingerprint = fp
	b.mu.Unlock()
}

func (b *fakeBackend) eventSnapshot() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.events...)
}

func (b *fakeBackend) calls() (apply, load, confirm, save int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.applyCalls, b.loadCalls, b.confirmCalls, b.saveCalls
}

func (b *fakeBackend) Capture(context.Context) (vyos.Snapshot, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	fp := b.current
	b.events = append(b.events, "capture@"+fp)
	commands := "set interfaces ethernet eth0 description '" + fp + "'\n"
	return vyos.Snapshot{Fingerprint: fp, Commands: []byte(commands), ConfigNative: []byte("system {\n    host-name \"" + fp + "\"\n}\n"), ConfigJSON: []byte(`{"system":{"host-name":"` + fp + `"}}`)}, nil
}

func (b *fakeBackend) Apply(_ context.Context, changes []vyos.Change, minutes int) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.applyCalls++
	b.lastChanges = append([]vyos.Change(nil), changes...)
	b.lastConfirmMin = minutes
	before := b.current
	b.events = append(b.events, fmt.Sprintf("apply:%d@%s", minutes, before))
	if b.applyErr != nil {
		if b.applyErrSetsState && b.applyFingerprint != "" {
			b.current = b.applyFingerprint
		}
		return b.applyErr
	}
	if b.applyFingerprint != "" {
		b.current = b.applyFingerprint
	}
	return nil
}

func (b *fakeBackend) Confirm(context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.confirmCalls++
	b.events = append(b.events, "confirm@"+b.current)
	if b.confirmFailures > 0 {
		b.confirmFailures--
		if b.confirmErr != nil {
			return b.confirmErr
		}
		return errors.New("confirm failed")
	}
	return nil
}

func (b *fakeBackend) Save(context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.saveCalls++
	b.events = append(b.events, "save@"+b.current)
	if b.saveFailures > 0 {
		b.saveFailures--
		if b.saveErr != nil {
			return b.saveErr
		}
		return errors.New("save failed")
	}
	return nil
}

func (b *fakeBackend) LoadCommit(_ context.Context, snapshotPath string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.loadCalls++
	b.lastLoadPath = snapshotPath
	b.events = append(b.events, "load@"+b.current)
	if b.loadFailures > 0 {
		b.loadFailures--
		if b.loadErr != nil {
			return b.loadErr
		}
		return errors.New("load failed")
	}
	if b.restoreOnLoad && b.loadFingerprint != "" {
		b.current = b.loadFingerprint
	}
	return nil
}

type fakeProbe struct {
	mu         sync.Mutex
	baseline   ProbeBaseline
	results    []ProbeResult
	checkCalls int
	captureErr error
}

func healthyResult() ProbeResult {
	return ProbeResult{Healthy: true, LinkUp: true, AddressesOK: true, PortsOK: true, GatewayOK: true}
}

func failedResult(detail string) ProbeResult {
	return ProbeResult{Healthy: false, LinkUp: true, AddressesOK: true, PortsOK: false, Detail: detail}
}

func (p *fakeProbe) Capture(context.Context, Config) (ProbeBaseline, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.captureErr != nil {
		return ProbeBaseline{}, p.captureErr
	}
	base := p.baseline
	if base.Interface == "" {
		base = ProbeBaseline{Interface: "eth0", RequiredIPs: []string{"192.0.2.2"}, Ports: []int{22, 443}, Healthy: true, LinkUp: true, AddressesOK: true, PortsOK: true}
	}
	return base, nil
}

func (p *fakeProbe) Check(context.Context, ProbeBaseline, Config) ProbeResult {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.checkCalls++
	if len(p.results) == 0 {
		r := healthyResult()
		r.CheckedAt = time.Now().UTC()
		return r
	}
	r := p.results[0]
	if len(p.results) > 1 {
		p.results = p.results[1:]
	}
	r.CheckedAt = time.Now().UTC()
	return r
}

func (p *fakeProbe) push(results ...ProbeResult) {
	p.mu.Lock()
	p.results = append(p.results, results...)
	p.mu.Unlock()
}

type harness struct {
	engine  *Engine
	backend *fakeBackend
	clock   *fakeClock
	probe   *fakeProbe
	store   *Store
	cfg     Config
	dir     string
}

func newHarness(t *testing.T, mutate func(*Config)) *harness {
	t.Helper()
	cfg := DefaultConfig()
	dir := t.TempDir()
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.RuntimeDir = filepath.Join(dir, "run")
	cfg.AdminSocket = filepath.Join(cfg.RuntimeDir, "guardd-admin.sock")
	cfg.APISocket = filepath.Join(cfg.RuntimeDir, "guardd-api.sock")
	cfg.RetryDelay = time.Millisecond
	cfg.VerifyTimeout = 200 * time.Millisecond
	if mutate != nil {
		mutate(&cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("test config invalid: %v", err)
	}
	store, err := OpenStore(cfg.StateDir)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	clock := &fakeClock{now: time.Date(2026, 12, 28, 5, 0, 0, 0, time.UTC)}
	backend := newFakeBackend()
	probe := &fakeProbe{}
	engine, err := NewEngine(cfg, backend, store, probe, Options{Clock: clock.Now, BootID: "boot-1"})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return &harness{engine: engine, backend: backend, clock: clock, probe: probe, store: store, cfg: cfg, dir: dir}
}

func (h *harness) initialize(t *testing.T) {
	t.Helper()
	if err := h.engine.Initialize(context.Background()); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
}

func validChange() []vyos.Change {
	return []vyos.Change{
		{Action: vyos.ActionSet, Path: []string{"firewall", "ipv4", "forward", "filter", "rule", "70", "description"}, Value: "test change"},
		{Action: vyos.ActionSet, Path: []string{"firewall", "ipv4", "forward", "filter", "rule", "70", "log"}},
	}
}

func (h *harness) apply(t *testing.T) Journal {
	t.Helper()
	j, err := h.engine.Apply(context.Background(), "reviewed change", validChange())
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if j.State != StateProbation {
		t.Fatalf("expected PROBATION after Apply, got %s", j.State)
	}
	return j
}

func eventsMatching(events []string, prefix string) []string {
	out := []string{}
	for _, event := range events {
		if strings.HasPrefix(event, prefix) {
			out = append(out, event)
		}
	}
	return out
}

func eventIndex(events []string, exact string) int {
	for i, event := range events {
		if event == exact {
			return i
		}
	}
	return -1
}
