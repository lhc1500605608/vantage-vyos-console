package router

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"vantage/internal/changes"
)

func base64Std(raw []byte) string { return base64.StdEncoding.EncodeToString(raw) }

const testSchema = `
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS changes (
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, title TEXT NOT NULL, summary TEXT NOT NULL, risk TEXT NOT NULL,
  diff_text TEXT NOT NULL, operations_json TEXT NOT NULL, action_json TEXT NOT NULL, status TEXT NOT NULL,
  actor_id INTEGER, actor_name TEXT NOT NULL, created_at INTEGER NOT NULL, applied_at INTEGER,
  confirm_deadline INTEGER, confirmed_at INTEGER, resolved_at INTEGER, snapshot_json TEXT, note TEXT
);
CREATE INDEX IF NOT EXISTS idx_changes_status ON changes(status, created_at);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor_id INTEGER, actor_name TEXT NOT NULL,
  action TEXT NOT NULL, target TEXT NOT NULL, result TEXT NOT NULL CHECK (result IN ('success', 'failure')),
  detail TEXT, ip TEXT
);
CREATE TABLE IF NOT EXISTS flows (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, client_id TEXT, client_name TEXT NOT NULL,
  src_ip TEXT NOT NULL, src_port INTEGER NOT NULL, dst_ip TEXT NOT NULL, dst_port INTEGER NOT NULL,
  protocol TEXT NOT NULL, domain TEXT, app TEXT NOT NULL, category TEXT NOT NULL,
  upload_bytes INTEGER NOT NULL, download_bytes INTEGER NOT NULL, packets INTEGER NOT NULL, duration_ms INTEGER NOT NULL,
  action TEXT NOT NULL, risk TEXT NOT NULL, risk_reason TEXT, rule TEXT, country TEXT, asn TEXT
);
`

func newTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(testSchema); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

var adminActor = changes.Actor{ID: 1, DisplayName: "管理员", Role: "admin"}

type testEnv struct {
	db    *sql.DB
	demo  *DemoService
	svc   *changes.Service
	opts  DemoOptions
	clock time.Time
}

func newTestEnv(t *testing.T, confirmSeconds int) *testEnv {
	t.Helper()
	db := newTestDB(t)
	return newTestEnvWithDB(t, db, confirmSeconds)
}

func newTestEnvWithDB(t *testing.T, db *sql.DB, confirmSeconds int) *testEnv {
	t.Helper()
	env := &testEnv{db: db, clock: time.Now()}
	env.opts = DemoOptions{ConfirmSeconds: confirmSeconds, Now: func() time.Time { return env.clock }}
	demo, err := NewDemoService(db, env.opts)
	if err != nil {
		t.Fatalf("NewDemoService: %v", err)
	}
	env.demo = demo
	env.svc = changes.NewService(db, demo, changes.Options{ConfirmSeconds: confirmSeconds, Audit: changes.NewSQLAuditSink(db)})
	return env
}

func (e *testEnv) stage(t *testing.T, input string) *changes.ChangeRecord {
	t.Helper()
	rec, err := e.svc.Stage(context.Background(), json.RawMessage(input), adminActor, "127.0.0.1")
	if err != nil {
		t.Fatalf("stage %s: %v", input, err)
	}
	return rec
}

func (e *testEnv) stageErr(t *testing.T, input string) error {
	t.Helper()
	_, err := e.svc.Stage(context.Background(), json.RawMessage(input), adminActor, "127.0.0.1")
	if err == nil {
		t.Fatalf("expected stage error for %s", input)
	}
	return err
}

func (e *testEnv) apply(t *testing.T, id string) *changes.ChangeRecord {
	t.Helper()
	rec, err := e.svc.Apply(context.Background(), id, adminActor, "127.0.0.1")
	if err != nil {
		t.Fatalf("apply %s: %v", id, err)
	}
	return rec
}

func (e *testEnv) confirm(t *testing.T, id string) *changes.ConfirmResult {
	t.Helper()
	res, err := e.svc.Confirm(context.Background(), id, adminActor, "127.0.0.1")
	if err != nil {
		t.Fatalf("confirm %s: %v", id, err)
	}
	return res
}

func (e *testEnv) applyAndConfirm(t *testing.T, id string) {
	t.Helper()
	e.apply(t, id)
	res := e.confirm(t, id)
	if res.Change.Status != changes.StatusApplied {
		t.Fatalf("confirm status = %s", res.Change.Status)
	}
}

func (e *testEnv) state(t *testing.T) *changes.ChangesState {
	t.Helper()
	st, err := e.svc.State(context.Background())
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	return st
}

func wantAppErr(t *testing.T, err error, status int, code string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %d/%s, got nil", status, code)
	}
	appErr, ok := err.(*changes.AppError)
	if !ok {
		t.Fatalf("expected *changes.AppError, got %T: %v", err, err)
	}
	if appErr.Status != status || appErr.Code != code {
		t.Fatalf("expected %d/%s, got %d/%s (%s)", status, code, appErr.Status, appErr.Code, appErr.Message)
	}
}

func auditActions(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.Query(`SELECT action FROM audit_log ORDER BY id`)
	if err != nil {
		t.Fatalf("query audit: %v", err)
	}
	defer rows.Close()
	var actions []string
	for rows.Next() {
		var action string
		if err := rows.Scan(&action); err != nil {
			t.Fatal(err)
		}
		actions = append(actions, action)
	}
	return actions
}

func contains(list []string, item string) bool {
	for _, value := range list {
		if value == item {
			return true
		}
	}
	return false
}

func TestDemoSeedShape(t *testing.T) {
	env := newTestEnv(t, 90)
	ctx := context.Background()

	ifaces, err := env.demo.Interfaces(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(ifaces) != 6 {
		t.Fatalf("interfaces = %d, want 6", len(ifaces))
	}
	wantDesc := map[string]string{
		"eth0": "WAN · 电信千兆", "eth1": "LAN · 办公与无线", "eth2": "LAN · 访客与 IoT",
		"eth3": "DMZ · 服务器区", "eth4": "WAN2 · 联通备用", "wg0": "WireGuard · 远程接入",
	}
	for _, iface := range ifaces {
		if wantDesc[iface.Name] != iface.Description {
			t.Errorf("%s description = %q, want %q", iface.Name, iface.Description, wantDesc[iface.Name])
		}
		if iface.RxBps == nil || iface.TxBps == nil {
			t.Errorf("%s missing rates", iface.Name)
		}
	}
	for _, iface := range ifaces {
		if iface.Name == "eth4" && (iface.OperStatus != "down" || *iface.RxBps != 0 || *iface.TxBps != 0) {
			t.Errorf("eth4 should be down with zero rates: %+v", iface)
		}
		if iface.Name == "wg0" && (iface.Mac != nil || iface.SpeedMbps != nil || iface.RxErrors != nil) {
			t.Errorf("wg0 nullable fields should be null: %+v", iface)
		}
	}

	fw, err := env.demo.Firewall(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(fw.Chains) != 3 || len(fw.Chains["forward"].Rules) != 7 || len(fw.Chains["input"].Rules) != 6 || len(fw.Chains["output"].Rules) != 1 {
		t.Fatalf("unexpected firewall shape: forward=%d input=%d output=%d", len(fw.Chains["forward"].Rules), len(fw.Chains["input"].Rules), len(fw.Chains["output"].Rules))
	}
	if fw.Chains["forward"].DefaultAction != "drop" || fw.Chains["output"].DefaultAction != "accept" {
		t.Fatalf("unexpected default actions")
	}
	aliases := map[string]changes.FirewallAlias{}
	for _, alias := range fw.Aliases {
		aliases[alias.Name] = alias
	}
	if len(aliases) != 4 || aliases["OFFICE_NETS"].UsedBy != 1 || aliases["WEB_PORTS"].UsedBy != 1 || aliases["PRINTFARM_MACS"].UsedBy != 0 {
		t.Fatalf("unexpected aliases: %+v", fw.Aliases)
	}
	if fw.Stateful == nil || fw.Stateful.Established != 1240 || fw.Stateful.Invalid != 42 {
		t.Fatalf("unexpected stateful counters: %+v", fw.Stateful)
	}
	if fw.TotalHits == nil || *fw.TotalHits == 0 || fw.BlockedToday == nil {
		t.Fatalf("missing hit counters")
	}

	nat, _ := env.demo.Nat(ctx)
	if len(nat.Rules) != 3 || !nat.Masquerade.Enabled || nat.Masquerade.InterfaceName == nil || *nat.Masquerade.InterfaceName != "eth0" {
		t.Fatalf("unexpected nat: %+v", nat)
	}
	routes, _ := env.demo.Routes(ctx)
	if len(routes.Routes) != 4 {
		t.Fatalf("routes = %d", len(routes.Routes))
	}
	clients, _ := env.demo.Clients(ctx)
	if len(clients.Clients) != 14 || len(clients.QuarantinedIDs) != 0 {
		t.Fatalf("clients = %d quarantined = %d", len(clients.Clients), len(clients.QuarantinedIDs))
	}
	dhcp, _ := env.demo.DHCP(ctx)
	if len(dhcp.Pools) != 2 || len(dhcp.Reservations) != 4 || len(dhcp.Leases) != 13 || len(dhcp.DNSUpstreams) != 4 {
		t.Fatalf("dhcp shape: pools=%d reservations=%d leases=%d dns=%d", len(dhcp.Pools), len(dhcp.Reservations), len(dhcp.Leases), len(dhcp.DNSUpstreams))
	}
	for _, lease := range dhcp.Leases {
		wantStatic := lease.IP == "10.10.10.20" || lease.IP == "10.10.10.31" || lease.IP == "10.10.10.88" || lease.IP == "10.20.30.18"
		if lease.IsStatic != wantStatic {
			t.Errorf("lease %s isStatic=%v want %v", lease.ID, lease.IsStatic, wantStatic)
		}
		if lease.PoolID != "lan-office" && lease.PoolID != "lan-guest" {
			t.Errorf("lease %s unexpected pool %s", lease.ID, lease.PoolID)
		}
	}
	wg, _ := env.demo.WireGuard(ctx)
	if len(wg.Interfaces) != 1 || wg.Interfaces[0].Name != "wg0" || len(wg.Interfaces[0].Peers) != 3 {
		t.Fatalf("unexpected wireguard seed: %+v", wg)
	}
	peerNames := []string{}
	for _, p := range wg.Interfaces[0].Peers {
		peerNames = append(peerNames, p.Name)
		if !changes.ValidateWireGuardKey(p.PublicKey) {
			t.Errorf("seeded peer %s has invalid public key", p.Name)
		}
	}
	if strings.Join(peerNames, ",") != "laptop-chen,nas-backup,travel-router" {
		t.Fatalf("unexpected peers: %v", peerNames)
	}
	if wg.Notices == nil || len(wg.Notices) != 0 {
		t.Fatalf("demo wireguard notices must be an empty array")
	}
	sec, _ := env.demo.Security(ctx)
	// 70 +2 base, forward drop +8, input drop +5, logging active +4, active blocks +3 = 92.
	if len(sec.Events) != 8 || sec.Score == nil || *sec.Score != 92 {
		t.Fatalf("unexpected security: events=%d score=%v", len(sec.Events), sec.Score)
	}
	if len(sec.ActiveBlocks) != 2 || len(sec.Controls) != 6 {
		t.Fatalf("blocks=%d controls=%d", len(sec.ActiveBlocks), len(sec.Controls))
	}
	if sec.Stats.EventsToday != 8 || sec.Stats.Blocked != 4 || sec.Stats.Unresolved != 6 || sec.Stats.BlockedSources != 2 {
		t.Fatalf("unexpected security stats: %+v", sec.Stats)
	}
	// events sorted by ts desc: evt-001 is the newest.
	if sec.Events[0].ID != "evt-001" || sec.Events[0].Resolved {
		t.Fatalf("events not sorted newest-first: %s", sec.Events[0].ID)
	}
	firstBlock := sec.ActiveBlocks[0]
	if firstBlock.GroupID != "grp-seed-ssh" || firstBlock.IP != "198.51.100.77" || len(firstBlock.Rules) != 1 || !firstBlock.Degraded || firstBlock.Warning == nil {
		t.Fatalf("degraded block not detected: %+v", firstBlock)
	}
}

func TestDemoOverviewSystemConfigAndSearch(t *testing.T) {
	env := newTestEnv(t, 90)
	ctx := context.Background()

	overview, err := env.demo.Overview(ctx, "1h")
	if err != nil {
		t.Fatal(err)
	}
	if overview.Mode != "demo" || overview.Traffic.Range != "1h" || len(overview.Traffic.Series) != 31 {
		t.Fatalf("unexpected 1h overview: range=%s points=%d", overview.Traffic.Range, len(overview.Traffic.Series))
	}
	if overview.Router.Hostname != "edge-gw-01" || overview.Router.UptimeSeconds == nil || *overview.Router.UptimeSeconds < 17*86400 {
		t.Fatalf("unexpected router meta: %+v", overview.Router)
	}
	if overview.Stats.OnlineClients == nil || *overview.Stats.OnlineClients != 12 || *overview.Stats.TotalClients != 14 {
		t.Fatalf("unexpected client stats: online=%v total=%v", overview.Stats.OnlineClients, overview.Stats.TotalClients)
	}
	if overview.Health.CPU == nil || len(overview.Health.Load) != 3 || *overview.Health.Disk != 31.8 {
		t.Fatalf("unexpected health: %+v", overview.Health)
	}
	if len(overview.RecentEvents) != 4 || overview.RecentEvents[0].ID != "evt-001" {
		t.Fatalf("unexpected recent events: %d", len(overview.RecentEvents))
	}
	if overview.Collector.Netflow || overview.Collector.HTTPIngest {
		t.Fatalf("collector flags should default to false")
	}
	o24, _ := env.demo.Overview(ctx, "bogus")
	if o24.Traffic.Range != "24h" || len(o24.Traffic.Series) != 49 {
		t.Fatalf("bogus range should fall back to 24h: %s %d", o24.Traffic.Range, len(o24.Traffic.Series))
	}
	if o24.Traffic.PeakDown < o24.Traffic.Down-200 || o24.Traffic.PeakDown == 0 {
		t.Fatalf("peakDown inconsistent: %v", o24.Traffic.PeakDown)
	}

	sys, err := env.demo.System(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(sys.Services) != 6 || sys.Storage.RetentionDays != 30 || sys.Storage.ConfirmSeconds != 90 || sys.Storage.FlowRecords != 0 || sys.Storage.AuditLogs != 0 {
		t.Fatalf("unexpected system: %+v", sys.Storage)
	}
	if sys.Storage.NetflowPort != nil || sys.Storage.APIEndpoint != nil {
		t.Fatalf("nullable storage fields should be null")
	}

	text, err := env.demo.ConfigText(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"# Vantage 运行配置预览（演示模式，由当前运行状态生成）",
		"set system host-name 'edge-gw-01'",
		"set interfaces ethernet eth0 address '203.0.113.42/24'",
		"set interfaces ethernet eth2 description 'LAN · 访客与 IoT'",
		"set firewall ipv4 forward filter default-action 'drop'",
		"set firewall ipv4 forward filter rule 35 source group network-group 'OFFICE_NETS'",
		"set firewall ipv4 input filter rule 50 log",
		"set nat source rule 100 translation address 'masquerade'",
		"set protocols static route 0.0.0.0/0 next-hop '203.0.113.1'",
		"set service dhcp-server shared-network-name LAN_OFFICE subnet 10.10.10.0/24 range lan-office start '10.10.10.100'",
		"set service dhcp-server shared-network-name LAN_OFFICE subnet 10.10.10.0/24 static-mapping res-nas-finance mac '24:5E:BE:0A:11:8C'",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("config text missing %q", want)
		}
	}
	if !strings.HasSuffix(text, "\n") {
		t.Errorf("config text must end with newline")
	}

	search, err := env.demo.Search(ctx, "nas")
	if err != nil {
		t.Fatal(err)
	}
	if len(search.Clients) == 0 || search.Clients[0].ID != "nas-finance" {
		t.Errorf("client search failed: %+v", search.Clients)
	}
	search, _ = env.demo.Search(ctx, "#35")
	if len(search.Rules) != 1 || search.Rules[0].ID != 35 || search.Rules[0].Chain != "forward" {
		t.Errorf("rule search failed: %+v", search.Rules)
	}
	search, _ = env.demo.Search(ctx, "192.168.50")
	if len(search.Routes) != 1 || search.Routes[0].NextHop != "10.10.10.2" {
		t.Errorf("route search failed: %+v", search.Routes)
	}
	empty, _ := env.demo.Search(ctx, "   ")
	if len(empty.Clients)+len(empty.Rules)+len(empty.Routes)+len(empty.Flows) != 0 || empty.Clients == nil || empty.Flows == nil {
		t.Errorf("empty search should return empty arrays: %+v", empty)
	}
}

func TestDemoJSONShapeIsCamelCase(t *testing.T) {
	env := newTestEnv(t, 90)
	ctx := context.Background()
	overview, _ := env.demo.Overview(ctx, "24h")
	raw, _ := json.Marshal(overview)
	text := string(raw)
	for _, key := range []string{
		`"generatedAt"`, `"uptimeSeconds"`, `"peakDown"`, `"peakUp"`, `"onlineClients"`, `"totalClients"`,
		`"activeSessions"`, `"blockedToday"`, `"topApps"`, `"recentEvents"`, `"httpIngest"`, `"rxBps"`, `"txBps"`, `"rxBytes"`, `"speedMbps"`, `"operStatus"`, `"adminUp"`,
	} {
		if !strings.Contains(text, key) {
			t.Errorf("overview JSON missing %s", key)
		}
	}
	fw, _ := env.demo.Firewall(ctx)
	raw, _ = json.Marshal(fw)
	text = string(raw)
	for _, key := range []string{`"defaultAction"`, `"sourceGroup"`, `"destinationPortGroup"`, `"lastHitAt"`, `"managedBy"`, `"clientId"`, `"groupId"`, `"usedBy"`, `"createdAt"`, `"totalHits"`, `"stateful"`, `"established"`} {
		if !strings.Contains(text, key) {
			t.Errorf("firewall JSON missing %s", key)
		}
	}
	// firewall rules always include nullable keys as null.
	if !strings.Contains(text, `"sourcePort":null`) || !strings.Contains(text, `"destinationPort":null`) {
		t.Errorf("nullable rule fields should be emitted as null")
	}
	state := env.state(t)
	raw, _ = json.Marshal(state)
	if !strings.Contains(string(raw), `"pendingConfirm":null`) || !strings.Contains(string(raw), `"staged":[]`) || !strings.Contains(string(raw), `"confirmSeconds":90`) {
		t.Errorf("changes state JSON mismatch: %s", raw)
	}
}

const e2eFirewallAdd = `{"type":"firewall.rule.add","payload":{"chain":"forward","description":"E2E 阻断测试规则","action":"drop","protocol":"tcp","source":"10.20.30.0/24","destination":"10.10.10.50","destinationPort":"445","log":true}}`

func TestFirewallRuleStageApplyConfirmDiscard(t *testing.T) {
	env := newTestEnv(t, 90)
	ctx := context.Background()

	// Validation failures never create a change.
	wantAppErr(t, env.stageErr(t, `{"type":"firewall.rule.add","payload":{"chain":"forward","description":"非法端口规则","action":"drop","protocol":"any","destinationPort":"445","log":false}}`), 400, "VALIDATION_ERROR")
	wantAppErr(t, env.stageErr(t, `{"type":"firewall.rule.add","payload":{"chain":"forward","description":"非法地址规则","action":"drop","protocol":"tcp","source":"999.1.1.1/24","log":false}}`), 400, "VALIDATION_ERROR")

	change := env.stage(t, e2eFirewallAdd)
	if change.Title != "新增防火墙规则 #70" || change.Status != "staged" || change.Risk != "medium" || change.OperationsCount != 7 {
		t.Fatalf("unexpected staged change: %+v", change)
	}
	for _, want := range []string{
		"+ set firewall ipv4 forward filter rule 70 action 'drop'",
		"+ set firewall ipv4 forward filter rule 70 destination port '445'",
		"+ set firewall ipv4 forward filter rule 70 log",
	} {
		if !strings.Contains(change.Diff, want) {
			t.Errorf("diff missing %q:\n%s", want, change.Diff)
		}
	}
	if change.ActorID == nil || *change.ActorID != 1 || change.ActorName != "管理员" {
		t.Errorf("actor not recorded: %+v", change)
	}

	// Staging must not change the running state.
	fw, _ := env.demo.Firewall(ctx)
	for _, rule := range fw.Chains["forward"].Rules {
		if rule.ID == 70 {
			t.Fatalf("staging must not apply the rule")
		}
	}
	// A second stage is rejected while one is staged.
	wantAppErr(t, env.stageErr(t, `{"type":"firewall.rule.toggle","payload":{"chain":"forward","id":30,"enabled":false}}`), 409, "CHANGE_IN_PROGRESS")

	applied, err := env.svc.Apply(ctx, change.ID, adminActor, "127.0.0.1")
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if applied.Status != "pending_confirm" || applied.AppliedAt == nil || applied.ConfirmDeadline == nil {
		t.Fatalf("unexpected applied record: %+v", applied)
	}
	if *applied.ConfirmDeadline < time.Now().UnixMilli()+60_000 {
		t.Fatalf("confirm deadline too soon: %d", *applied.ConfirmDeadline)
	}

	// Applied (unconfirmed) rule is visible and matches the draft.
	fw, _ = env.demo.Firewall(ctx)
	var newRule *changes.FirewallRule
	for i := range fw.Chains["forward"].Rules {
		if fw.Chains["forward"].Rules[i].ID == 70 {
			newRule = &fw.Chains["forward"].Rules[i]
		}
	}
	if newRule == nil {
		t.Fatalf("applied rule #70 not visible")
	}
	if newRule.Description != "E2E 阻断测试规则" || newRule.Action != "drop" || newRule.Protocol == nil || *newRule.Protocol != "tcp" ||
		newRule.Source == nil || *newRule.Source != "10.20.30.0/24" || newRule.Destination == nil || *newRule.Destination != "10.10.10.50" ||
		newRule.DestinationPort == nil || *newRule.DestinationPort != "445" || !newRule.Log {
		t.Fatalf("applied rule mismatch: %+v", newRule)
	}
	// Staging while pending is rejected.
	wantAppErr(t, env.stageErr(t, `{"type":"firewall.rule.toggle","payload":{"chain":"forward","id":30,"enabled":false}}`), 409, "CHANGE_IN_PROGRESS")

	confirmed := env.confirm(t, change.ID)
	if confirmed.Change.Status != "applied" || confirmed.Change.ConfirmedAt == nil || *confirmed.Change.ConfirmedAt == 0 {
		t.Fatalf("unexpected confirm result: %+v", confirmed.Change)
	}
	if len(confirmed.Warnings) != 0 || confirmed.Warnings == nil {
		t.Fatalf("warnings must be an empty array: %#v", confirmed.Warnings)
	}
	state := env.state(t)
	if len(state.Staged) != 0 || state.PendingConfirm != nil || len(state.History) != 1 || state.History[0].ID != change.ID || state.History[0].Status != "applied" {
		t.Fatalf("unexpected state after confirm: %+v", state)
	}

	// The applied change survives a simulated restart (state was persisted).
	restarted, err := NewDemoService(env.db, env.opts)
	if err != nil {
		t.Fatal(err)
	}
	fwAfterRestart, _ := restarted.Firewall(ctx)
	found := false
	for _, rule := range fwAfterRestart.Chains["forward"].Rules {
		if rule.ID == 70 {
			found = true
		}
	}
	if !found {
		t.Fatalf("confirmed rule was not persisted")
	}

	// Toggle #70, then discard it.
	toggle := env.stage(t, `{"type":"firewall.rule.toggle","payload":{"chain":"forward","id":70,"enabled":false}}`)
	if !strings.Contains(toggle.Diff, "~ 禁用防火墙规则 #70") {
		t.Fatalf("unexpected toggle diff: %s", toggle.Diff)
	}
	discarded, err := env.svc.Discard(ctx, toggle.ID, adminActor, "127.0.0.1")
	if err != nil {
		t.Fatalf("discard: %v", err)
	}
	if discarded.Status != "discarded" || discarded.ResolvedAt == nil {
		t.Fatalf("unexpected discarded record: %+v", discarded)
	}
	fw, _ = env.demo.Firewall(ctx)
	for _, rule := range fw.Chains["forward"].Rules {
		if rule.ID == 70 && !rule.Enabled {
			t.Fatalf("discarded toggle must not change state")
		}
	}
	// Operator may discard only its own staged change.
	operator := changes.Actor{ID: 2, DisplayName: "运维", Role: "operator"}
	other := env.stage(t, `{"type":"firewall.rule.toggle","payload":{"chain":"forward","id":70,"enabled":false}}`)
	if env.svc.CanDiscard(other, operator) {
		t.Errorf("operator must not discard another user's staged change")
	}
	own, err := env.svc.Stage(ctx, json.RawMessage(`{"type":"firewall.rule.toggle","payload":{"chain":"forward","id":70,"enabled":false}}`), operator, "127.0.0.1")
	// still one staged change -> reject; discard `other` first as admin
	if err == nil {
		t.Fatalf("expected CHANGE_IN_PROGRESS for second stage")
	}
	if _, err := env.svc.Discard(ctx, other.ID, adminActor, "127.0.0.1"); err != nil {
		t.Fatalf("admin discard: %v", err)
	}
	own, err = env.svc.Stage(ctx, json.RawMessage(`{"type":"firewall.rule.toggle","payload":{"chain":"forward","id":70,"enabled":false}}`), operator, "127.0.0.1")
	if err != nil {
		t.Fatalf("operator stage: %v", err)
	}
	if !env.svc.CanDiscard(own, operator) || env.svc.CanDiscard(own, adminActor) != true {
		t.Errorf("CanDiscard ownership check failed")
	}
	if _, err := env.svc.Discard(ctx, own.ID, operator, "127.0.0.1"); err != nil {
		t.Fatalf("owner discard: %v", err)
	}

	wantAppErr(t, env.stageErr(t, `{"type":"firewall.rule.delete","payload":{"chain":"forward","id":9999}}`), 404, "NOT_FOUND")

	actions := auditActions(t, env.db)
	for _, want := range []string{"change.staged", "change.applied", "change.confirmed", "change.discarded"} {
		if !contains(actions, want) {
			t.Errorf("audit trail missing %s: %v", want, actions)
		}
	}
}

func TestConfirmTimeoutAutoRollback(t *testing.T) {
	env := newTestEnv(t, 1)
	ctx := context.Background()
	change := env.stage(t, `{"type":"client.block","payload":{"clientId":"guest-iphone"}}`)
	if change.Title != "隔离终端 访客 iPhone 15" {
		t.Fatalf("title = %s", change.Title)
	}
	env.apply(t, change.ID)
	clients, _ := env.demo.Clients(ctx)
	if len(clients.QuarantinedIDs) != 1 || clients.QuarantinedIDs[0] != "guest-iphone" {
		t.Fatalf("client not quarantined during confirm window: %v", clients.QuarantinedIDs)
	}
	fw, _ := env.demo.Firewall(ctx)
	var rule *changes.FirewallRule
	for i := range fw.Chains["forward"].Rules {
		if fw.Chains["forward"].Rules[i].ID == 70 {
			rule = &fw.Chains["forward"].Rules[i]
		}
	}
	if rule == nil || rule.ManagedBy == nil || *rule.ManagedBy != "client" || rule.Source == nil || *rule.Source != "10.20.30.57" {
		t.Fatalf("managed client rule mismatch: %+v", rule)
	}

	deadline := time.Now().Add(5 * time.Second)
	reverted := false
	for time.Now().Before(deadline) {
		st := env.state(t)
		if st.PendingConfirm == nil && len(st.History) == 1 && st.History[0].ID == change.ID && st.History[0].Status == "reverted" {
			reverted = true
			if st.History[0].Note == nil || !strings.Contains(*st.History[0].Note, "自动回滚") {
				t.Errorf("unexpected revert note: %v", st.History[0].Note)
			}
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !reverted {
		t.Fatalf("change was not auto-reverted after the confirm window")
	}
	clients, _ = env.demo.Clients(ctx)
	if len(clients.QuarantinedIDs) != 0 {
		t.Fatalf("quarantine not reverted: %v", clients.QuarantinedIDs)
	}
	fw, _ = env.demo.Firewall(ctx)
	for _, r := range fw.Chains["forward"].Rules {
		if r.ID == 70 {
			t.Fatalf("rule #70 still present after rollback")
		}
	}
	_, err := env.svc.Confirm(ctx, change.ID, adminActor, "127.0.0.1")
	wantAppErr(t, err, 409, "INVALID_STATE")

	actions := auditActions(t, env.db)
	if !contains(actions, "change.reverted") {
		t.Errorf("audit trail missing change.reverted: %v", actions)
	}
	var actor, result string
	if err := env.db.QueryRow(`SELECT actor_name, result FROM audit_log WHERE action = 'change.reverted' ORDER BY id DESC LIMIT 1`).Scan(&actor, &result); err != nil {
		t.Fatal(err)
	}
	if actor != "系统" || result != "success" {
		t.Fatalf("revert audit actor=%q result=%q", actor, result)
	}
}

func TestRecoveryOfPendingChangeAfterRestart(t *testing.T) {
	env := newTestEnv(t, 90)
	ctx := context.Background()
	change := env.stage(t, `{"type":"route.add","payload":{"destination":"10.30.0.0/24","nextHop":"10.10.10.254","description":"重启恢复测试"}}`)
	env.apply(t, change.ID)
	// Simulate a process crash: the new service instance shares the SQLite DB.
	restarted, err := NewDemoService(env.db, env.opts)
	if err != nil {
		t.Fatal(err)
	}
	// Applied-but-unconfirmed state was never persisted, so the restarted router is pre-change.
	routes, _ := restarted.Routes(ctx)
	for _, route := range routes.Routes {
		if route.Destination == "10.30.0.0/24" {
			t.Fatalf("unconfirmed change should not survive a restart")
		}
	}
	svc2 := changes.NewService(env.db, restarted, changes.Options{ConfirmSeconds: 90, Audit: changes.NewSQLAuditSink(env.db)})
	if err := svc2.Initialize(ctx); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	st, err := svc2.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.PendingConfirm != nil || len(st.History) != 1 || st.History[0].Status != "reverted" {
		t.Fatalf("pending change not recovered: %+v", st)
	}
	if st.History[0].Note == nil || !strings.Contains(*st.History[0].Note, "服务重启时未确认") {
		t.Fatalf("unexpected recovery note: %v", st.History[0].Note)
	}
	// Late confirmation is rejected.
	_, err = svc2.Confirm(ctx, change.ID, adminActor, "127.0.0.1")
	wantAppErr(t, err, 409, "INVALID_STATE")
}

func TestNatRouteInterfaceWorkflow(t *testing.T) {
	env := newTestEnv(t, 90)
	ctx := context.Background()

	wantAppErr(t, env.stageErr(t, `{"type":"nat.rule.add","payload":{"description":"冲突映射","protocol":"tcp","inboundInterface":"eth0","externalPort":3389,"internalAddress":"10.10.10.99","internalPort":3389}}`), 409, "PORT_CONFLICT")
	wantAppErr(t, env.stageErr(t, `{"type":"nat.rule.add","payload":{"description":"错误接口","protocol":"tcp","inboundInterface":"eth99","externalPort":9000,"internalAddress":"10.10.10.99","internalPort":80}}`), 400, "VALIDATION_ERROR")

	nat := env.stage(t, `{"type":"nat.rule.add","payload":{"description":"测试 HTTPS 映射","protocol":"tcp","inboundInterface":"eth0","externalPort":9443,"internalAddress":"10.10.10.20","internalPort":443,"sourceCidr":"203.0.113.77/24"}}`)
	if nat.Title != "新增端口转发 #40" || !strings.Contains(nat.Summary, "eth0 :9443/TCP → 10.10.10.20:443") {
		t.Fatalf("unexpected nat change: %s / %s", nat.Title, nat.Summary)
	}
	env.applyAndConfirm(t, nat.ID)
	natData, _ := env.demo.Nat(ctx)
	var added *changes.NatRule
	for i := range natData.Rules {
		if natData.Rules[i].ID == 40 {
			added = &natData.Rules[i]
		}
	}
	if added == nil || added.ExternalPort != 9443 || added.SourceCidr == nil || *added.SourceCidr != "203.0.113.0/24" || !added.Enabled {
		t.Fatalf("nat rule not applied correctly: %+v", added)
	}
	disableNat := env.stage(t, `{"type":"nat.rule.toggle","payload":{"id":40,"enabled":false}}`)
	env.applyAndConfirm(t, disableNat.ID)
	natData, _ = env.demo.Nat(ctx)
	for _, rule := range natData.Rules {
		if rule.ID == 40 && rule.Enabled {
			t.Fatalf("nat rule should be disabled")
		}
	}
	deleteNat := env.stage(t, `{"type":"nat.rule.delete","payload":{"id":40}}`)
	env.applyAndConfirm(t, deleteNat.ID)
	natData, _ = env.demo.Nat(ctx)
	if len(natData.Rules) != 3 {
		t.Fatalf("nat rule not deleted")
	}

	wantAppErr(t, env.stageErr(t, `{"type":"route.add","payload":{"destination":"10.30.0.0/24","nextHop":"not-an-ip"}}`), 400, "VALIDATION_ERROR")
	route := env.stage(t, `{"type":"route.add","payload":{"destination":"10.30.0.5/24","nextHop":"10.10.10.254","description":"E2E 测试网段"}}`)
	if route.Title != "新增静态路由 10.30.0.0/24" {
		t.Fatalf("route title = %s", route.Title)
	}
	env.applyAndConfirm(t, route.ID)
	routes, _ := env.demo.Routes(ctx)
	found := false
	for _, r := range routes.Routes {
		if r.Destination == "10.30.0.0/24" && r.Enabled && r.Description == "E2E 测试网段" {
			found = true
		}
	}
	if !found {
		t.Fatalf("route not added: %+v", routes.Routes)
	}
	wantAppErr(t, env.stageErr(t, `{"type":"route.add","payload":{"destination":"10.30.0.0/24","nextHop":"10.10.10.253"}}`), 409, "ROUTE_EXISTS")
	routeOff := env.stage(t, `{"type":"route.toggle","payload":{"destination":"10.30.0.0/24","enabled":false}}`)
	env.applyAndConfirm(t, routeOff.ID)
	routeDelete := env.stage(t, `{"type":"route.delete","payload":{"destination":"10.30.0.0/24"}}`)
	env.applyAndConfirm(t, routeDelete.ID)
	routes, _ = env.demo.Routes(ctx)
	if len(routes.Routes) != 4 {
		t.Fatalf("route not deleted: %d", len(routes.Routes))
	}

	iface := env.stage(t, `{"type":"interface.description.set","payload":{"name":"eth1","description":"LAN · 办公核心"}}`)
	if iface.Title != "修改接口 eth1 描述" || !strings.Contains(iface.Diff, "set interfaces ethernet eth1 description 'LAN · 办公核心'") {
		t.Fatalf("unexpected iface change: %s\n%s", iface.Title, iface.Diff)
	}
	env.applyAndConfirm(t, iface.ID)
	ifaces, _ := env.demo.Interfaces(ctx)
	for _, item := range ifaces {
		if item.Name == "eth1" && item.Description != "LAN · 办公核心" {
			t.Fatalf("eth1 description not applied: %q", item.Description)
		}
	}
	wantAppErr(t, env.stageErr(t, `{"type":"interface.description.set","payload":{"name":"eth1","description":"LAN · 办公核心"}}`), 409, "NO_CHANGE")
}

func TestSecurityControlsWorkflow(t *testing.T) {
	env := newTestEnv(t, 90)
	ctx := context.Background()

	isolate := env.stage(t, `{"type":"client.block","payload":{"clientId":"guest-iphone"}}`)
	env.applyAndConfirm(t, isolate.ID)
	clients, _ := env.demo.Clients(ctx)
	if strings.Join(clients.QuarantinedIDs, ",") != "guest-iphone" {
		t.Fatalf("quarantined = %v", clients.QuarantinedIDs)
	}
	fw, _ := env.demo.Firewall(ctx)
	var rule *changes.FirewallRule
	for i := range fw.Chains["forward"].Rules {
		r := &fw.Chains["forward"].Rules[i]
		if r.ManagedBy != nil && *r.ManagedBy == "client" {
			rule = r
		}
	}
	if rule == nil || rule.ID != 70 || rule.Source == nil || *rule.Source != "10.20.30.57" || !rule.Log {
		t.Fatalf("unexpected isolation rule: %+v", rule)
	}
	wantAppErr(t, env.stageErr(t, `{"type":"client.block","payload":{"clientId":"guest-iphone"}}`), 409, "ALREADY_BLOCKED")

	unisolate := env.stage(t, `{"type":"client.unblock","payload":{"clientId":"guest-iphone"}}`)
	env.applyAndConfirm(t, unisolate.ID)
	clients, _ = env.demo.Clients(ctx)
	if len(clients.QuarantinedIDs) != 0 {
		t.Fatalf("quarantine not removed: %v", clients.QuarantinedIDs)
	}

	block := env.stage(t, `{"type":"security.block_source","payload":{"ip":"203.0.113.77","reason":"持续扫描","eventId":"evt-003"}}`)
	if block.Title != "封禁威胁源 203.0.113.77" || block.OperationsCount != 8 {
		t.Fatalf("unexpected block change: %s ops=%d", block.Title, block.OperationsCount)
	}
	env.applyAndConfirm(t, block.ID)
	fw, _ = env.demo.Firewall(ctx)
	var forwardRule, inputRule *changes.FirewallRule
	for i := range fw.Chains["forward"].Rules {
		r := &fw.Chains["forward"].Rules[i]
		if r.Source != nil && *r.Source == "203.0.113.77" {
			forwardRule = r
		}
	}
	for i := range fw.Chains["input"].Rules {
		r := &fw.Chains["input"].Rules[i]
		if r.Source != nil && *r.Source == "203.0.113.77" {
			inputRule = r
		}
	}
	if forwardRule == nil || inputRule == nil {
		t.Fatalf("block rules missing in forward/input: %v %v", forwardRule, inputRule)
	}
	if derefStr(forwardRule.ManagedBy) != "security" || derefStr(inputRule.ManagedBy) != "security" || derefStr(forwardRule.GroupID) != derefStr(inputRule.GroupID) || forwardRule.Action != "drop" {
		t.Fatalf("unexpected block rules: %+v / %+v", forwardRule, inputRule)
	}
	sec, _ := env.demo.Security(ctx)
	var active *changes.ActiveBlock
	for i := range sec.ActiveBlocks {
		if sec.ActiveBlocks[i].IP == "203.0.113.77" {
			active = &sec.ActiveBlocks[i]
		}
	}
	if active == nil || len(active.Rules) != 2 || active.Degraded {
		t.Fatalf("active block missing or degraded: %+v", active)
	}
	wantAppErr(t, env.stageErr(t, `{"type":"security.block_source","payload":{"ip":"203.0.113.77","reason":"重复封禁"}}`), 409, "ALREADY_BLOCKED")

	unblock := env.stage(t, `{"type":"security.unblock_source","payload":{"groupId":"`+active.GroupID+`"}}`)
	env.applyAndConfirm(t, unblock.ID)
	fw, _ = env.demo.Firewall(ctx)
	for _, chain := range []string{"forward", "input"} {
		for _, r := range fw.Chains[chain].Rules {
			if r.Source != nil && *r.Source == "203.0.113.77" {
				t.Fatalf("block rule not removed from %s", chain)
			}
		}
	}
	sec, _ = env.demo.Security(ctx)
	for _, b := range sec.ActiveBlocks {
		if b.IP == "203.0.113.77" {
			t.Fatalf("active block still reported")
		}
	}
	wantAppErr(t, env.stageErr(t, `{"type":"security.block_source","payload":{"ip":"not-an-ip","reason":"测试"}}`), 400, "VALIDATION_ERROR")

	before := sec.Stats.Unresolved
	resolved := env.stage(t, `{"type":"security.block_source","payload":{"ip":"203.0.113.99","reason":"测试封禁"}}`)
	env.applyAndConfirm(t, resolved.ID)

	if err := env.demo.ResolveEvent(ctx, "evt-003", true); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	sec, _ = env.demo.Security(ctx)
	for _, event := range sec.Events {
		if event.ID == "evt-003" && !event.Resolved {
			t.Fatalf("event not resolved")
		}
	}
	wantAppErr(t, env.demo.ResolveEvent(ctx, "evt-nope", true), 404, "NOT_FOUND")
	_ = before
	// resolving is persisted
	restarted, _ := NewDemoService(env.db, env.opts)
	sec, _ = restarted.Security(ctx)
	for _, event := range sec.Events {
		if event.ID == "evt-003" && !event.Resolved {
			t.Fatalf("resolved event was not persisted")
		}
	}
}

func TestDhcpReservationsWorkflow(t *testing.T) {
	env := newTestEnv(t, 90)
	ctx := context.Background()
	base := `"hostname":"test-nas","mac":"A8:60:B6:1C:4E:99","networkName":"LAN_OFFICE","subnet":"10.10.10.0/24"`

	wantAppErr(t, env.stageErr(t, `{"type":"dhcp.reservation.add","payload":{`+base+`,"ip":"10.10.10.150","mac":"ZZ:ZZ"}}`), 400, "VALIDATION_ERROR")
	wantAppErr(t, env.stageErr(t, `{"type":"dhcp.reservation.add","payload":{`+base+`,"ip":"10.10.10.36"}}`), 409, "LEASE_CONFLICT")
	wantAppErr(t, env.stageErr(t, `{"type":"dhcp.reservation.add","payload":{`+base+`,"ip":"10.10.10.1"}}`), 400, "VALIDATION_ERROR")

	change := env.stage(t, `{"type":"dhcp.reservation.add","payload":{`+base+`,"ip":"10.10.10.150"}}`)
	if change.Title != "添加静态地址分配 test-nas" || !strings.Contains(change.Diff, "static-mapping res-") {
		t.Fatalf("unexpected dhcp change: %s\n%s", change.Title, change.Diff)
	}
	env.applyAndConfirm(t, change.ID)
	dhcp, _ := env.demo.DHCP(ctx)
	var reservation *changes.DhcpReservation
	for i := range dhcp.Reservations {
		if dhcp.Reservations[i].IP == "10.10.10.150" {
			reservation = &dhcp.Reservations[i]
		}
	}
	if reservation == nil || reservation.Mac != "A8:60:B6:1C:4E:99" || reservation.NetworkName != "LAN_OFFICE" {
		t.Fatalf("reservation not added: %+v", reservation)
	}
	wantAppErr(t, env.stageErr(t, `{"type":"dhcp.reservation.add","payload":{"hostname":"other-nas","mac":"A8:60:B6:1C:4E:98","networkName":"LAN_OFFICE","subnet":"10.10.10.0/24","ip":"10.10.10.150"}}`), 409, "IP_RESERVED")
	deletion := env.stage(t, `{"type":"dhcp.reservation.delete","payload":{"id":"`+reservation.ID+`"}}`)
	env.applyAndConfirm(t, deletion.ID)
	dhcp, _ = env.demo.DHCP(ctx)
	if len(dhcp.Reservations) != 4 {
		t.Fatalf("reservation not deleted: %d", len(dhcp.Reservations))
	}
}

func TestWireGuardPeerWorkflow(t *testing.T) {
	env := newTestEnv(t, 90)
	ctx := context.Background()
	newKey := func(seed byte) string {
		raw := make([]byte, 32)
		for i := range raw {
			raw[i] = seed
		}
		return base64Std(raw)
	}
	add := env.stage(t, `{"type":"wireguard.peer.add","payload":{"interface":"wg0","name":"phone-li","description":"李的手机","publicKey":"`+newKey(7)+`","allowedIps":["10.88.0.5/32"],"endpoint":"vpn.example.test:51820","persistentKeepalive":25}}`)
	env.applyAndConfirm(t, add.ID)
	wg, _ := env.demo.WireGuard(ctx)
	names := []string{}
	for _, peer := range wg.Interfaces[0].Peers {
		names = append(names, peer.Name)
	}
	if strings.Join(names, ",") != "laptop-chen,nas-backup,phone-li,travel-router" {
		t.Fatalf("peer not added/sorted: %v", names)
	}
	// key conflicts are rejected while preparing the change
	wantAppErr(t, env.stageErr(t, `{"type":"wireguard.peer.add","payload":{"interface":"wg0","name":"other","publicKey":"`+newKey(7)+`","allowedIps":["10.88.0.9/32"]}}`), 409, "WIREGUARD_KEY_CONFLICT")
	// a stale staged action that conflicts at apply time leaves the change staged
	staleAction := changes.NewAction(changes.ActWireGuardPeerAdd, changes.WireGuardPeerPayload{
		Interface: "wg0", Peer: changes.WireGuardPeer{Name: "stale", PublicKey: newKey(7), AllowedIPs: []string{"10.88.0.9/32"}, Enabled: true},
	})
	if _, err := env.demo.ApplyChange(ctx, &changes.StoredChange{Action: staleAction}); err == nil {
		t.Fatalf("expected demo apply-level key conflict")
	} else {
		wantAppErr(t, err, 409, "WIREGUARD_KEY_CONFLICT")
	}

	edit := env.stage(t, `{"type":"wireguard.peer.edit","payload":{"interface":"wg0","name":"nas-backup","description":"财务 NAS 异地加密备份","publicKey":"`+newKey(2)+`","allowedIps":["10.88.0.3/32","10.88.0.4/32"],"endpoint":"198.51.100.25:51821","persistentKeepalive":40}}`)
	env.applyAndConfirm(t, edit.ID)
	wg, _ = env.demo.WireGuard(ctx)
	for _, peer := range wg.Interfaces[0].Peers {
		if peer.Name == "nas-backup" {
			if !peer.PresharedKeyConfigured || peer.Enabled != true || peer.Endpoint == nil || *peer.Endpoint != "198.51.100.25:51821" || len(peer.AllowedIPs) != 2 || peer.PersistentKeepalive == nil || *peer.PersistentKeepalive != 40 || peer.LatestHandshakeAt == nil || peer.RxBytes == nil {
				t.Fatalf("peer edit lost runtime fields: %+v", peer)
			}
		}
	}
	del := env.stage(t, `{"type":"wireguard.peer.delete","payload":{"interface":"wg0","name":"phone-li"}}`)
	env.applyAndConfirm(t, del.ID)
	wg, _ = env.demo.WireGuard(ctx)
	if len(wg.Interfaces[0].Peers) != 3 {
		t.Fatalf("peer not deleted: %d", len(wg.Interfaces[0].Peers))
	}
}

func TestNewDemoServiceLoadsPersistedState(t *testing.T) {
	db := newTestDB(t)
	fixed := time.UnixMilli(1_800_000_000_000)
	opts := DemoOptions{Now: func() time.Time { return fixed }}
	first, err := NewDemoService(db, opts)
	if err != nil {
		t.Fatal(err)
	}
	// Confirm a change writes the state back to kv.
	action := changes.NewAction(changes.ActInterfaceDescSet, changes.InterfaceDescriptionPayload{Name: "eth2", Type: "ethernet", Description: "LAN · 访客"})
	apply, err := first.ApplyChange(context.Background(), &changes.StoredChange{Action: action})
	if err != nil || apply.Snapshot == nil {
		t.Fatalf("apply: %v", err)
	}
	if _, err := first.ConfirmChange(context.Background(), &changes.StoredChange{}); err != nil {
		t.Fatal(err)
	}
	second, err := NewDemoService(db, opts)
	if err != nil {
		t.Fatal(err)
	}
	ifaces, _ := second.Interfaces(context.Background())
	got := ""
	for _, iface := range ifaces {
		if iface.Name == "eth2" {
			got = iface.Description
		}
	}
	if got != "LAN · 访客" {
		t.Fatalf("persisted state not reloaded: %q", got)
	}
	// Corrupt stored state falls back to a fresh seed.
	if err := setKvString(db, demoStateKey, "{not json"); err != nil {
		t.Fatal(err)
	}
	third, err := NewDemoService(db, opts)
	if err != nil {
		t.Fatal(err)
	}
	overview, _ := third.Overview(context.Background(), "24h")
	if overview.Router.Hostname != "edge-gw-01" {
		t.Fatalf("corrupt state should reseed")
	}
}
