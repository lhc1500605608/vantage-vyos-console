package router

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"vantage/internal/hostfacts"
	"vantage/internal/store"
	"vantage/internal/vyos"
)

type fakeGuardWithObs struct {
	snap *hostfacts.PrivilegedSnapshot
}

func (f *fakeGuardWithObs) Apply(context.Context, string, []vyos.Change) (*GuardTx, error) {
	return &GuardTx{TxID: "tx-1"}, nil
}
func (f *fakeGuardWithObs) Confirm(context.Context, string) (*GuardTx, error) {
	return &GuardTx{TxID: "tx-1"}, nil
}
func (f *fakeGuardWithObs) Rollback(context.Context, string) (*GuardTx, error) {
	return &GuardTx{TxID: "tx-1"}, nil
}
func (f *fakeGuardWithObs) HostObs(context.Context) (*hostfacts.PrivilegedSnapshot, error) {
	return f.snap, nil
}

func TestLiveConntrackAndFirewallLogsSecurityCenter(t *testing.T) {
	ctx := context.Background()
	fake := newFakeVyos(t)
	st, err := store.Open(filepath.Join(t.TempDir(), "vantage.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	now := time.Date(2026, 12, 31, 15, 0, 0, 0, time.UTC)
	ctCount := int64(2)
	ctMax := int64(65536)
	guardObs := &fakeGuardWithObs{
		snap: &hostfacts.PrivilegedSnapshot{
			CollectedAt: now,
			Conntrack: hostfacts.ConntrackFacts{
				SectionStatus: hostfacts.SectionStatus{Available: true},
				Source:        "procfs",
				Count:         &ctCount,
				Max:           &ctMax,
				Items: []hostfacts.ConntrackEntry{
					{Family: "ipv4", Protocol: "tcp", State: "ESTABLISHED", SrcIP: "192.168.10.20", SrcPort: 50000, DstIP: "1.1.1.1", DstPort: 443, BytesOrig: 1200, BytesReply: 9400, Assured: true},
				},
			},
			FirewallLogs: hostfacts.FirewallLogFacts{
				SectionStatus: hostfacts.SectionStatus{Available: true},
				Source:        "journalctl",
				Items: []hostfacts.FirewallLogEntry{
					{ID: "fwlog-1", Timestamp: now.Add(-10 * time.Second).UnixMilli(), Action: "drop", Chain: "ipv4-INP-filter", Rule: "20", Prefix: "ipv4-INP-filter-20-D", InIface: "eth0", SrcIP: "198.51.100.77", DstIP: "10.233.0.190", Protocol: "TCP", SrcPort: 51111, DstPort: 22},
					{ID: "fwlog-2", Timestamp: now.Add(-5 * time.Second).UnixMilli(), Action: "drop", Chain: "ipv4-INP-filter", Rule: "20", Prefix: "ipv4-INP-filter-20-D", InIface: "eth0", SrcIP: "198.51.100.77", DstIP: "10.233.0.190", Protocol: "TCP", SrcPort: 51112, DstPort: 22},
				},
			},
		},
	}

	live, err := NewLiveService(LiveOptions{
		Client: newFakeClient(t, fake),
		Guard:  guardObs,
		DB:     st.DB(),
		Now:    func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	ct, err := live.Conntrack(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !ct.Available || ct.Source != "procfs" || ct.Count == nil || *ct.Count != 2 || len(ct.Items) != 1 {
		t.Fatalf("unexpected live conntrack: %+v", ct)
	}

	sec, err := live.Security(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sec.Score == nil || len(sec.Events) != 1 {
		t.Fatalf("expected live security score + 1 aggregated event, got score=%v events=%d", sec.Score, len(sec.Events))
	}
	ev := sec.Events[0]
	if ev.Count == nil || *ev.Count != 2 || ev.Severity != "high" || ev.Category != "bruteforce" || ev.Resolved {
		t.Fatalf("unexpected aggregated fwlog event: %+v", ev)
	}
	if sec.Stats.Blocked != 2 || sec.Stats.Unresolved != 1 {
		t.Fatalf("unexpected security stats: %+v", sec.Stats)
	}

	if err := live.ResolveEvent(ctx, ev.ID, true); err != nil {
		t.Fatalf("ResolveEvent failed: %v", err)
	}
	sec2, err := live.Security(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !sec2.Events[0].Resolved || sec2.Stats.Unresolved != 0 {
		t.Fatalf("expected resolved event persisted, got %+v stats=%+v", sec2.Events[0], sec2.Stats)
	}
}
