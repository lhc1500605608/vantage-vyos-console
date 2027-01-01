package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"vantage/internal/guard"
	"vantage/internal/ipc"
	"vantage/internal/rescue"
	"vantage/internal/version"
	"vantage/internal/vyos"
)

type svcBackend struct {
	mu           sync.Mutex
	current      string
	lastPre      string
	applyTarget  string
	confirmCalls int
	saveCalls    int
	loadCalls    int
}

func (b *svcBackend) Capture(context.Context) (vyos.Snapshot, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return vyos.Snapshot{Fingerprint: b.current, Commands: []byte("set interfaces ethernet eth0 description '" + b.current + "'\n"), ConfigNative: []byte("interfaces {\n    ethernet eth0 {\n        description \"" + b.current + "\"\n    }\n}\n")}, nil
}

func (b *svcBackend) Apply(context.Context, []vyos.Change, int) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lastPre = b.current
	if b.applyTarget != "" {
		b.current = b.applyTarget
	}
	return nil
}

func (b *svcBackend) Confirm(context.Context) error {
	b.mu.Lock()
	b.confirmCalls++
	b.mu.Unlock()
	return nil
}

func (b *svcBackend) Save(context.Context) error {
	b.mu.Lock()
	b.saveCalls++
	b.mu.Unlock()
	return nil
}

func (b *svcBackend) LoadCommit(context.Context, string) error {
	b.mu.Lock()
	b.loadCalls++
	if b.lastPre != "" {
		b.current = b.lastPre
	}
	b.mu.Unlock()
	return nil
}

func newTestService(t *testing.T, backend *svcBackend) (*service, *guard.Engine, *guard.Store, guard.Config) {
	t.Helper()
	dir := t.TempDir()
	cfg := guard.DefaultConfig()
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.RuntimeDir = filepath.Join(dir, "run")
	cfg.AdminSocket = filepath.Join(cfg.RuntimeDir, "admin.sock")
	cfg.APISocket = filepath.Join(cfg.RuntimeDir, "api.sock")
	cfg.RetryDelay = time.Millisecond
	cfg.VerifyTimeout = 200 * time.Millisecond
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	store, err := guard.OpenStore(cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := guard.NewEngine(cfg, backend, store, svcProbe{}, guard.Options{BootID: "boot-service", Logf: func(string, ...any) {}})
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	return &service{engine: engine, started: time.Now(), version: version.Version, pid: 4321}, engine, store, cfg
}

type svcProbe struct{}

func (svcProbe) Capture(context.Context, guard.Config) (guard.ProbeBaseline, error) {
	return guard.ProbeBaseline{Interface: "eth0", RequiredIPs: []string{"192.0.2.2"}, Ports: []int{22, 443}, Healthy: true, LinkUp: true, AddressesOK: true, PortsOK: true}, nil
}
func (svcProbe) Check(context.Context, guard.ProbeBaseline, guard.Config) guard.ProbeResult {
	return guard.ProbeResult{Healthy: true}
}

func TestAPIHandlerApplyConfirmRollbackAndOpRestrictions(t *testing.T) {
	ctx := context.Background()
	backend := &svcBackend{current: "fp-pre", applyTarget: "fp-post-1"}
	svc, _, store, _ := newTestService(t, backend)
	peer := ipc.Peer{UID: 1001, GID: 1001}

	if resp := svc.handleAPI(ctx, peer, ipc.Request{Op: "status"}); !resp.OK || resp.GuardStatus == nil || resp.GuardStatus.State != string(guard.StateIdle) || resp.GuardStatus.Active {
		t.Fatalf("API socket read-only status failed: %+v", resp)
	}
	if resp := svc.handleAPI(ctx, peer, ipc.Request{Op: "restore-lkg"}); resp.OK || resp.Code != "FORBIDDEN" {
		t.Fatalf("API socket must reject restore-lkg: %+v", resp)
	}
	changes := []vyos.Change{
		{Action: "set", Path: []string{"firewall", "ipv4", "forward", "filter", "rule", "70", "log"}},
		{Action: "set", Path: []string{"firewall", "ipv4", "forward", "filter", "rule", "70", "description"}, Value: "API programmatic change"},
	}
	apply := svc.handleAPI(ctx, peer, ipc.Request{Op: "apply", Summary: "API programmatic change", Changes: changes})
	if !apply.OK || apply.State != guard.StateProbation || apply.TxID == "" || apply.Deadline == nil {
		t.Fatalf("API apply failed: %+v", apply)
	}
	if j := svc.engine.Journal(); j.Origin != "api" || j.State != guard.StateProbation {
		t.Fatalf("journal origin/state wrong: %+v", j)
	}
	// Wrong txId must not confirm a different transaction.
	if bad := svc.handleAPI(ctx, peer, ipc.Request{Op: "confirm", TxID: "tx-wrong"}); bad.OK || bad.Code != "TX_MISMATCH" {
		t.Fatalf("expected TX_MISMATCH: %+v", bad)
	}
	confirm := svc.handleAPI(ctx, peer, ipc.Request{Op: "confirm", TxID: apply.TxID})
	if !confirm.OK || confirm.State != guard.StateCommitted || confirm.TxID != apply.TxID {
		t.Fatalf("API confirm failed: %+v", confirm)
	}
	if backend.confirmCalls != 1 || backend.saveCalls != 1 {
		t.Fatalf("expected native confirm+save once, got %d/%d", backend.confirmCalls, backend.saveCalls)
	}
	info, _, _ := store.Latest()
	if info.Fingerprint != "fp-post-1" {
		t.Fatalf("API-confirmed config not promoted: %+v", info)
	}
	// A second transaction can be rolled back through the API socket.
	backend.mu.Lock()
	backend.applyTarget = "fp-post-2"
	backend.mu.Unlock()
	apply2 := svc.handleAPI(ctx, peer, ipc.Request{Op: "apply", Summary: "second API change", Changes: changes})
	if !apply2.OK || apply2.TxID == apply.TxID {
		t.Fatalf("second API apply failed: %+v", apply2)
	}
	if mismatch := svc.handleAPI(ctx, peer, ipc.Request{Op: "rollback", TxID: apply.TxID}); mismatch.OK || mismatch.Code != "TX_MISMATCH" {
		t.Fatalf("stale rollback must be rejected: %+v", mismatch)
	}
	rollback := svc.handleAPI(ctx, peer, ipc.Request{Op: "rollback", TxID: apply2.TxID})
	if !rollback.OK || rollback.State != guard.StateRolledBack || rollback.TxID != apply2.TxID {
		t.Fatalf("API rollback failed: %+v", rollback)
	}
	if backend.loadCalls != 1 {
		t.Fatalf("expected one local rollback load, got %d", backend.loadCalls)
	}
	afterRollback, _, _ := store.Latest()
	if afterRollback.Fingerprint != "fp-post-1" {
		t.Fatalf("rollback must not change the last committed LKG: %+v", afterRollback)
	}
}

func TestAPIHandlerCannotConfirmAdminOriginJournal(t *testing.T) {
	ctx := context.Background()
	backend := &svcBackend{current: "fp-pre"}
	svc, _, store, _ := newTestService(t, backend)
	preName, err := store.SavePreSnapshot("tx-adminorigin", []byte("set system host-name 'pre'\n"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	journal := guard.Journal{
		Version: guard.JournalVersion, TxID: "tx-adminorigin", Origin: "admin", BootID: "boot-service", State: guard.StateProbation,
		PreFingerprint: "fp-pre", PostFingerprint: "fp-post", OperationSummary: "legacy admin-origin tx", CreatedAt: now,
		AppliedAt: &now, Deadline: now.Add(time.Minute), UpdatedAt: now, PreSnapshot: preName, ConfirmMinutes: 2,
	}
	if err := store.SaveJournal(journal); err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	backend.current = "fp-post"
	backend.mu.Unlock()
	// Reload the engine from the crafted WAL to model restart with an admin-origin tx.
	restarted, err := guard.NewEngine(svc.engine.Config(), backend, store, svcProbe{}, guard.Options{BootID: "boot-service"})
	if err != nil {
		t.Fatal(err)
	}
	svc.engine = restarted
	resp := svc.handleAPI(ctx, ipc.Peer{UID: 1001}, ipc.Request{Op: "confirm", TxID: "tx-adminorigin"})
	if resp.OK || resp.Code != "FORBIDDEN" {
		t.Fatalf("API must not confirm admin-origin tx: %+v", resp)
	}
	if backend.confirmCalls != 0 {
		t.Fatal("forbidden API confirm reached backend")
	}
	// The local root/vyos admin socket is allowed to confirm the same transaction.
	admin := svc.handleAdmin(ctx, ipc.Peer{UID: 0}, ipc.Request{Op: "confirm", TxID: "tx-adminorigin"})
	if !admin.OK || admin.State != guard.StateCommitted {
		t.Fatalf("admin confirm failed: %+v", admin)
	}
}

func TestAPIStatusIsReadOnlyAndLeaksNothingSensitive(t *testing.T) {
	ctx := context.Background()
	backend := &svcBackend{current: "fp-pre", applyTarget: "fp-post-api"}
	svc, _, store, _ := newTestService(t, backend)
	peer := ipc.Peer{UID: 1001}
	// Persist snapshots with distinctive names sentinels; none may appear in status.
	if _, err := store.SavePreSnapshot("tx-api-status", []byte("set system host-name 'secret-config-content'\n")); err != nil {
		t.Fatal(err)
	}
	changes := []vyos.Change{{Action: "set", Path: []string{"firewall", "ipv4", "input", "filter", "rule", "30", "log"}, Value: "api-status"}}
	apply := svc.handleAPI(ctx, peer, ipc.Request{Op: "apply", Summary: "apply /config/vantage/guardd/secret.snapshot now", Changes: changes})
	if !apply.OK || apply.State != guard.StateProbation {
		t.Fatalf("apply failed: %+v", apply)
	}
	resp := svc.handleAPI(ctx, peer, ipc.Request{Op: "status"})
	if !resp.OK || resp.GuardStatus == nil {
		t.Fatalf("API status failed: %+v", resp)
	}
	view := resp.GuardStatus
	if view.State != string(guard.StateProbation) || view.TxID != apply.TxID || view.Origin != "api" || !view.Active || view.Deadline == nil || view.Retries != 0 {
		t.Fatalf("unexpected API status view: %+v", view)
	}
	if strings.Contains(view.OperationSummary, "/config/") || !strings.Contains(view.OperationSummary, "[redacted-path]") {
		t.Fatalf("summary path not redacted: %q", view.OperationSummary)
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	joined := string(raw)
	for _, forbidden := range []string{"fp-pre", "fp-post-api", "secret-config-content", "secret.snapshot", "/config/", "preSnapshot", "boot-service", "baseline", "fingerprint", "fingerprints", "configText"} {
		if strings.Contains(joined, forbidden) {
			t.Errorf("API status response leaked %q: %s", forbidden, joined)
		}
	}
	// A raw status response must only expose the safe view keys we documented.
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	for key := range decoded {
		switch key {
		case "ok", "txId", "state", "guardStatus":
		default:
			t.Errorf("unexpected top-level key in API status response: %q", key)
		}
	}
	guardRaw, _ := json.Marshal(view)
	var guardMap map[string]any
	_ = json.Unmarshal(guardRaw, &guardMap)
	for key := range guardMap {
		switch key {
		case "state", "txId", "origin", "active", "operationSummary", "error", "reason", "retries", "deadline", "createdAt", "appliedAt", "remainingSeconds", "confirmMinutes":
		default:
			t.Errorf("unexpected guardStatus key: %q", key)
		}
	}

	// status is strictly read-only and accepts no parameters.
	for _, req := range []ipc.Request{
		{Op: "status", TxID: "x"},
		{Op: "status", Summary: "x"},
		{Op: "status", Changes: changes},
		{Op: "status", Snapshot: "baseline"},
		{Op: "status", Service: "vantage-guardd"},
	} {
		if bad := svc.handleAPI(ctx, peer, req); bad.OK || bad.Code != "INVALID_REQUEST" {
			t.Errorf("status with parameters must be rejected: %+v -> %+v", req, bad)
		}
	}
	if journal := svc.engine.Journal(); journal.State != guard.StateProbation || journal.TxID != apply.TxID || journal.OperationSummary != "apply /config/vantage/guardd/secret.snapshot now" {
		t.Fatalf("read-only status/pseudo-write requests changed the journal: %+v", journal)
	}
	if backend.confirmCalls != 0 || backend.saveCalls != 0 || backend.loadCalls != 0 {
		t.Fatalf("read-only status/pseudo-write requests reached backend: %+v", backend)
	}

	// Rollback through the API socket keeps write checks working and the safe
	// view reports ROLLED_BACK without baselines or snapshots.
	rollback := svc.handleAPI(ctx, peer, ipc.Request{Op: "rollback", TxID: apply.TxID})
	if !rollback.OK || rollback.State != guard.StateRolledBack {
		t.Fatalf("API rollback failed: %+v", rollback)
	}
	after := svc.handleAPI(ctx, peer, ipc.Request{Op: "status"})
	if !after.OK || after.GuardStatus == nil || after.GuardStatus.State != string(guard.StateRolledBack) || after.GuardStatus.Active || after.GuardStatus.TxID != apply.TxID {
		t.Fatalf("API rolled-back status mismatch: %+v", after.GuardStatus)
	}
}

func TestAPISocketPeerAuthorizationAndWriteRejection(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	backend := &svcBackend{current: "fp-pre", applyTarget: "fp-post-peer"}
	svc, _, _, _ := newTestService(t, backend)

	runServer := func(allowedUID, peerUID uint32) (string, func()) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server := &ipc.Server{
			AllowedUIDs: map[uint32]bool{allowedUID: true},
			PeerOf:      func(net.Conn) (ipc.Peer, error) { return ipc.Peer{UID: peerUID, GID: peerUID}, nil },
			Handler:     svc.handleAPI,
		}
		done := make(chan error, 1)
		go func() { done <- server.Serve(ctx, listener) }()
		return listener.Addr().String(), func() {
			_ = listener.Close()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Errorf("IPC server did not stop")
			}
		}
	}
	roundTrip := func(addr, line string) ipc.Response {
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write([]byte(line + "\n")); err != nil {
			t.Fatal(err)
		}
		scanner := bufio.NewScanner(conn)
		if !scanner.Scan() {
			t.Fatalf("no IPC response: %v", scanner.Err())
		}
		var resp ipc.Response
		if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
			t.Fatalf("decode IPC response %q: %v", scanner.Text(), err)
		}
		return resp
	}

	// Unauthorized peer cannot read status or write anything.
	addr, stop := runServer(1001, 1002)
	if resp := roundTrip(addr, `{"op":"status"}`); resp.OK || resp.Code != "FORBIDDEN" || resp.GuardStatus != nil {
		t.Fatalf("unauthorized peer must be rejected before the handler: %+v", resp)
	}
	if resp := roundTrip(addr, `{"op":"apply","changes":[{"action":"set","path":["system","host-name"],"value":"pwn"}]}`); resp.OK || resp.Code != "FORBIDDEN" {
		t.Fatalf("unauthorized peer apply must be rejected: %+v", resp)
	}
	stop()

	// Authorized API peer can read status but still cannot use admin-only ops.
	addr, stop = runServer(1001, 1001)
	defer stop()
	status := roundTrip(addr, `{"op":"status"}`)
	if !status.OK || status.GuardStatus == nil || status.GuardStatus.State != string(guard.StateIdle) {
		t.Fatalf("authorized API status failed: %+v", status)
	}
	for _, line := range []string{
		`{"op":"restore-lkg","snapshot":"baseline"}`,
		`{"op":"adopt-baseline"}`,
		`{"op":"rescue-allow-mgmt"}`,
		`{"op":"restart-service","service":"vantage-api"}`,
		`{"op":"no-such-op"}`,
	} {
		if resp := roundTrip(addr, line); resp.OK || resp.Code != "FORBIDDEN" {
			t.Errorf("API peer must not run admin/mutating op %s: %+v", line, resp)
		}
	}
	if journal := svc.engine.Journal(); journal.State != guard.StateIdle || journal.TxID != "" {
		t.Fatalf("rejected write ops changed journal: %+v", journal)
	}
	if backend.confirmCalls != 0 || backend.saveCalls != 0 || backend.loadCalls != 0 {
		t.Fatalf("rejected write ops reached backend: %+v", backend)
	}
}

func TestAdminHandlerStatusAllowlistAndInvalidService(t *testing.T) {
	ctx := context.Background()
	backend := &svcBackend{current: "fp-pre"}
	svc, _, _, _ := newTestService(t, backend)
	status := svc.handleAdmin(ctx, ipc.Peer{UID: 0}, ipc.Request{Op: "status"})
	if !status.OK || status.Status == nil || status.Daemon == nil || status.Daemon.PID != 4321 || status.Daemon.Version != version.Version {
		t.Fatalf("admin status failed: %+v", status)
	}
	if status.Status.State != guard.StateIdle || status.Status.Baseline == nil {
		t.Fatalf("expected idle status with initial baseline: %+v", status.Status)
	}
	bad := svc.handleAdmin(ctx, ipc.Peer{UID: 0}, ipc.Request{Op: "restart-service", Service: "sshd; rm -rf /"})
	if bad.OK || bad.Code != "INVALID_SERVICE" {
		t.Fatalf("service injection must be rejected before execution: %+v", bad)
	}
	for _, name := range []string{"vantage-guardd", "vantage-api", "vyos-http-api", "vantage-api.service"} {
		if _, err := rescue.ServiceUnit(name); err != nil {
			t.Errorf("allowlisted service %q rejected: %v", name, err)
		}
	}
	if unknown := svc.handleAdmin(ctx, ipc.Peer{UID: 0}, ipc.Request{Op: "no-such-op"}); unknown.OK || unknown.Code != "UNKNOWN_OP" {
		t.Fatalf("unknown op response: %+v", unknown)
	}
	if strings.TrimSpace(bad.Error) == "" {
		t.Fatal("error text missing")
	}
}
