package guard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"vantage/internal/vyos"
)

type commandBackend struct {
	*fakeBackend
	lines []string
}

func newCommandBackend(lines []string) *commandBackend {
	b := &commandBackend{fakeBackend: newFakeBackend(), lines: append([]string(nil), lines...)}
	b.syncFingerprint()
	return b
}

func (b *commandBackend) syncFingerprint() {
	sum := sha256.Sum256([]byte(strings.Join(b.lines, "\n")))
	b.current = "fp-" + hex.EncodeToString(sum[:8])
}

func (b *commandBackend) Capture(context.Context) (vyos.Snapshot, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.events = append(b.events, "capture@"+b.current)
	text := strings.Join(b.lines, "\n")
	if text != "" {
		text += "\n"
	}
	return vyos.Snapshot{Fingerprint: b.current, Commands: []byte(text), ConfigNative: []byte("system {\n    host-name \"test\"\n}\n"), ConfigJSON: []byte(`{"system":{"host-name":"test"}}`)}, nil
}

func (b *commandBackend) Apply(_ context.Context, changes []vyos.Change, minutes int) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.applyCalls++
	b.lastChanges = append([]vyos.Change(nil), changes...)
	b.lastConfirmMin = minutes
	b.events = append(b.events, "apply@"+b.current)
	for _, change := range changes {
		switch change.Action {
		case vyos.ActionSet:
			line := "set " + strings.Join(change.Path, " ")
			if change.Value != "" {
				line += " '" + change.Value + "'"
			}
			b.lines = append(b.lines, line)
		case vyos.ActionDelete:
			prefix := strings.Join(change.Path, " ")
			kept := b.lines[:0]
			for _, line := range b.lines {
				rest := strings.TrimPrefix(line, "set ")
				if rest == prefix || strings.HasPrefix(rest, prefix+" ") {
					continue
				}
				kept = append(kept, line)
			}
			b.lines = kept
		}
	}
	b.syncFingerprint()
	return nil
}

func (b *commandBackend) LoadCommit(ctx context.Context, path string) error {
	err := b.fakeBackend.LoadCommit(ctx, path)
	b.mu.Lock()
	b.syncFingerprint()
	b.mu.Unlock()
	return err
}

func newRescueHarness(t *testing.T) (*Engine, *commandBackend, *fakeClock, *Store, Config) {
	t.Helper()
	cfg := DefaultConfig()
	dir := t.TempDir()
	cfg.StateDir = dir + "/state"
	cfg.RuntimeDir = dir + "/run"
	cfg.AdminSocket = cfg.RuntimeDir + "/admin.sock"
	cfg.APISocket = cfg.RuntimeDir + "/api.sock"
	cfg.RetryDelay = time.Millisecond
	cfg.Interface = "br0"
	cfg.ManagementIPs = []string{"192.0.2.2"}
	cfg.ManagementPorts = []int{22, 80}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	backend := newCommandBackend([]string{
		"set firewall ipv4 input filter default-action 'drop'",
		"set firewall ipv4 input filter rule 10 action 'drop'",
		"set interfaces ethernet eth0 address '192.0.2.2/24'",
	})
	clock := &fakeClock{now: time.Date(2026, 12, 28, 5, 0, 0, 0, time.UTC)}
	engine, err := NewEngine(cfg, backend, store, &fakeProbe{}, Options{Clock: clock.Now, BootID: "boot-1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	return engine, backend, clock, store, cfg
}

func TestRescueRuleParsingAndIDSelection(t *testing.T) {
	commands := []byte("set firewall ipv4 input filter rule 1 action 'accept'\nset firewall ipv4 input filter rule '3' action 'drop'\nset firewall ipv4 input filter rule 10 description '[VANTAGE:rescue] Temporary SSH/HTTPS management access'\n")
	id, used := rescueRuleFromCommands(commands)
	if id != 10 || !used[1] || !used[3] || !used[10] {
		t.Fatalf("unexpected parsed rescue id=%d used=%v", id, used)
	}
	free, err := firstFreeRuleID(used)
	if err != nil || free != 2 {
		t.Fatalf("expected lowest free rule 2, got %d err=%v", free, err)
	}
	if _, err := firstFreeRuleID(map[int]bool{1: true, 2: true}); err != nil {
		t.Fatal("sanity")
	}
	changes := buildRescueAllowChanges(2, "br0", []string{"192.0.2.2"}, []int{22, 80})
	joined := ""
	for _, c := range changes {
		joined += strings.Join(c.Path, " ") + "=" + c.Value + "\n"
	}
	for _, want := range []string{"description=[VANTAGE:rescue]", "inbound-interface name=br0", "action=accept", "protocol=tcp", "destination address=192.0.2.2", "destination port=22", "destination port=80"} {
		if !strings.Contains(joined, want) {
			t.Errorf("rescue allow changes missing %q:\n%s", want, joined)
		}
	}
}

func TestRescueAllowAndCloseAreConfirmedSavedAndTagged(t *testing.T) {
	ctx := context.Background()
	engine, backend, _, store, _ := newRescueHarness(t)
	before, _, _ := store.Latest()
	result, err := engine.RescueAllowManagement(ctx)
	if err != nil {
		t.Fatalf("RescueAllowManagement: %v", err)
	}
	if !result.Active || result.RuleID != 1 || !result.Saved || len(result.AllowedPorts) != 2 || len(result.AllowedIPs) != 1 || result.InboundInterface != "br0" {
		t.Fatalf("unexpected rescue result: %+v", result)
	}
	apply, _, confirm, save := backend.calls()
	if apply != 1 || confirm != 1 || save != 1 {
		t.Fatalf("rescue allow expected apply=1 confirm=1 save=1, got %d/%d/%d", apply, confirm, save)
	}
	if backend.lastConfirmMin != 2 {
		t.Fatalf("rescue apply should use commit-confirm timer, got %d", backend.lastConfirmMin)
	}
	events := backend.eventSnapshot()
	applyAt := -1
	for i, event := range events {
		if strings.HasPrefix(event, "apply@") {
			applyAt = i
			break
		}
	}
	confirmAt := -1
	saveAt := -1
	for i := applyAt + 1; i < len(events); i++ {
		if strings.HasPrefix(events[i], "confirm@") && confirmAt < 0 {
			confirmAt = i
		}
		if strings.HasPrefix(events[i], "save@") && saveAt < 0 {
			saveAt = i
		}
	}
	if applyAt < 0 || confirmAt < 0 || saveAt < 0 || !(applyAt < confirmAt && confirmAt < saveAt) {
		t.Fatalf("rescue order must be apply -> confirm -> save: %v", events)
	}
	text := strings.Join(backend.lines, "\n")
	for _, want := range []string{
		"set firewall ipv4 input filter rule 1 description '[VANTAGE:rescue] Temporary SSH/HTTPS management access'",
		"set firewall ipv4 input filter rule 1 inbound-interface name 'br0'",
		"set firewall ipv4 input filter rule 1 action 'accept'",
		"set firewall ipv4 input filter rule 1 protocol 'tcp'",
		"set firewall ipv4 input filter rule 1 destination address '192.0.2.2'",
		"set firewall ipv4 input filter rule 1 destination port '22'",
		"set firewall ipv4 input filter rule 1 destination port '80'",
		"set firewall ipv4 input filter rule 10 action 'drop'",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("running config missing %q:\n%s", want, text)
		}
	}
	if j := engine.Journal(); j.RescueRuleID != 1 || j.State != StateIdle {
		t.Fatalf("journal did not record rescue rule: %+v", j)
	}
	again, err := engine.RescueAllowManagement(ctx)
	if err != nil || again.RuleID != 1 || again.Saved || again.InboundInterface != "br0" {
		t.Fatalf("idempotent allow should return existing rule: %+v err=%v", again, err)
	}
	apply, _, confirm, save = backend.calls()
	if apply != 1 || confirm != 1 || save != 1 {
		t.Fatal("idempotent allow must not touch backend again")
	}
	afterAllow, _, _ := store.Latest()
	if afterAllow.Name != before.Name || afterAllow.Fingerprint != before.Fingerprint {
		t.Fatal("rescue rule must not modify LKG baseline")
	}
	closed, err := engine.RescueCloseManagement(ctx)
	if err != nil {
		t.Fatalf("RescueCloseManagement: %v", err)
	}
	if closed.Active || closed.RuleID != 1 || !closed.Saved {
		t.Fatalf("unexpected close result: %+v", closed)
	}
	apply, _, confirm, save = backend.calls()
	if apply != 2 || confirm != 2 || save != 2 {
		t.Fatalf("close should apply(delete)+confirm+save: %d/%d/%d", apply, confirm, save)
	}
	text = strings.Join(backend.lines, "\n")
	if strings.Contains(text, "[VANTAGE:rescue]") || strings.Contains(text, "rule 1 ") {
		t.Fatalf("rescue rule was not removed:\n%s", text)
	}
	if !strings.Contains(text, "rule 10 action 'drop'") {
		t.Fatal("close deleted a non-Vantage rule")
	}
	if j := engine.Journal(); j.RescueRuleID != 0 {
		t.Fatalf("journal still records rescue rule: %+v", j)
	}
}

func TestRescueConfirmFailureDoesNotSaveOrRecordActive(t *testing.T) {
	engine, backend, _, _, _ := newRescueHarness(t)
	backend.mu.Lock()
	backend.confirmFailures = 999
	backend.confirmErr = context.DeadlineExceeded
	backend.mu.Unlock()
	_, err := engine.RescueAllowManagement(context.Background())
	if CodeOf(err) != "RESCUE_CONFIRM_FAILED" {
		t.Fatalf("expected RESCUE_CONFIRM_FAILED, got %v", err)
	}
	_, _, confirm, save := backend.calls()
	if confirm != 2 || save != 0 {
		t.Fatalf("failed confirm should be bounded and not save: confirm=%d save=%d", confirm, save)
	}
	if j := engine.Journal(); j.RescueRuleID != 0 || j.State != StateIdle {
		t.Fatalf("confirm failure must not record rule active: %+v", j)
	}
}

func TestRescueRefusedWhileActiveTransaction(t *testing.T) {
	engine, backend, _, _, _ := newRescueHarness(t)
	if _, err := engine.Apply(context.Background(), "active change", validChange()); err != nil {
		t.Fatalf("setup Apply: %v", err)
	}
	beforeApply, _, _, _ := backend.calls()
	_, err := engine.RescueAllowManagement(context.Background())
	if CodeOf(err) != "ACTIVE_TRANSACTION" {
		t.Fatalf("expected ACTIVE_TRANSACTION, got %v", err)
	}
	_, err = engine.RescueCloseManagement(context.Background())
	if CodeOf(err) != "ACTIVE_TRANSACTION" {
		t.Fatalf("expected ACTIVE_TRANSACTION for close, got %v", err)
	}
	afterApply, _, _, _ := backend.calls()
	if beforeApply != afterApply {
		t.Fatal("rescue operations touched backend while transaction active")
	}
}
