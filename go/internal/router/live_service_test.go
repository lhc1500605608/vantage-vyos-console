package router

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"vantage/internal/changes"
	"vantage/internal/vyos"
)

type fakeCall struct {
	Endpoint string
	Form     map[string]string
}

type fakeConfigure struct {
	Commands      []any
	ConfirmTime   int64
	HasConfirmTTL bool
}

type fakeVyos struct {
	mu               sync.Mutex
	config           map[string]any
	commands         string
	version          string
	hostname         string
	key              string
	calls            []fakeCall
	configureCalls   []fakeConfigure
	fallbackConfirms int
	confirmed        bool
	saved            bool
	configureErr     error
	confirmErr       error
	confirmFallback  bool
	saveErr          error
	failConfig       bool
	retrievals       int
}

func newFakeVyos(t *testing.T) *fakeVyos {
	t.Helper()
	pub, priv, err := changes.GenerateWireGuardKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_ = pub
	fake := &fakeVyos{config: decodeLiveConfig(t, priv), key: "test-api-key", version: "VyOS 1.6 · Test", hostname: "info-host"}
	fake.commands = strings.Join([]string{
		"set service ssh port '2222'",
		"set interfaces wireguard wg0 private-key 'super-secret-private-key'",
		"set interfaces pppoe pppoe0 authentication password 'super-secret-password'",
		"set system login radius-server 192.0.2.20 key 'radius-secret'",
		"set interfaces ethernet eth0 description 'uplink https://user:uri-secret@example.test/path'",
	}, "\n")
	return fake
}

func jsonBody(v any) TransportResponse {
	raw, _ := json.Marshal(v)
	return TransportResponse{Status: 200, Body: string(raw)}
}

func (f *fakeVyos) Post(ctx context.Context, endpoint string, form map[string]string) (TransportResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, fakeCall{Endpoint: endpoint, Form: form})
	if f.key != "" && form["key"] != f.key {
		return TransportResponse{Status: 401, Body: `{"success":false,"error":"unauthorized"}`}, nil
	}
	var data any
	dec := json.NewDecoder(strings.NewReader(form["data"]))
	dec.UseNumber()
	_ = dec.Decode(&data)
	switch endpoint {
	case "retrieve":
		if f.failConfig {
			return TransportResponse{Status: 500, Body: `{"success":false,"error":"config read failed"}`}, nil
		}
		f.retrievals++
		return jsonBody(map[string]any{"success": true, "data": f.config}), nil
	case "show":
		return jsonBody(map[string]any{"success": true, "data": f.commands}), nil
	case "config-file":
		m, _ := data.(map[string]any)
		op, _ := m["op"].(string)
		switch op {
		case "confirm":
			if f.confirmFallback {
				return TransportResponse{Status: 400, Body: `{"success":false,"error":"not a valid operation"}`}, nil
			}
			if f.confirmErr != nil {
				return TransportResponse{Status: 500, Body: `{"success":false,"error":"confirm rejected"}`}, nil
			}
			f.confirmed = true
			return jsonBody(map[string]any{"success": true}), nil
		case "save":
			if f.saveErr != nil {
				return TransportResponse{Status: 500, Body: `{"success":false,"error":"disk full"}`}, nil
			}
			f.saved = true
			return jsonBody(map[string]any{"success": true}), nil
		}
		return TransportResponse{Status: 400, Body: `{"success":false,"error":"bad config-file op"}`}, nil
	case "configure":
		if f.configureErr != nil {
			raw, _ := json.Marshal(map[string]any{"success": false, "error": f.configureErr.Error()})
			return TransportResponse{Status: 500, Body: string(raw)}, nil
		}
		switch d := data.(type) {
		case []any:
			f.configureCalls = append(f.configureCalls, fakeConfigure{Commands: d})
			applyFakeCommands(f.config, d)
			return jsonBody(map[string]any{"success": true}), nil
		case map[string]any:
			if op, _ := d["op"].(string); op == "confirm" {
				f.fallbackConfirms++
				f.confirmed = true
				return jsonBody(map[string]any{"success": true}), nil
			}
			cmds, _ := d["commands"].([]any)
			call := fakeConfigure{Commands: cmds}
			if raw, ok := d["confirm_time"]; ok {
				if n, ok := raw.(json.Number); ok {
					call.ConfirmTime, _ = n.Int64()
					call.HasConfirmTTL = true
				}
			}
			f.configureCalls = append(f.configureCalls, call)
			applyFakeCommands(f.config, cmds)
			return jsonBody(map[string]any{"success": true}), nil
		}
		return TransportResponse{Status: 400, Body: `{"success":false,"error":"invalid configure payload"}`}, nil
	}
	return TransportResponse{Status: 404, Body: `{"success":false,"error":"not found"}`}, nil
}

func (f *fakeVyos) Get(ctx context.Context, endpoint string) (TransportResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, fakeCall{Endpoint: endpoint})
	if endpoint == "info" {
		return jsonBody(map[string]any{"success": true, "data": map[string]any{"version": f.version, "hostname": f.hostname}}), nil
	}
	return TransportResponse{Status: 404, Body: `{"success":false,"error":"not found"}`}, nil
}

func (f *fakeVyos) cloneConfig(t *testing.T) map[string]any {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, err := json.Marshal(f.config)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func (f *fakeVyos) setConfig(config map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.config = config
}

func applyFakeCommands(config map[string]any, commands []any) {
	for _, raw := range commands {
		cmd, _ := raw.(map[string]any)
		op, _ := cmd["op"].(string)
		pathRaw, _ := cmd["path"].([]any)
		path := make([]string, 0, len(pathRaw))
		for _, item := range pathRaw {
			if s, ok := item.(string); ok {
				path = append(path, s)
			}
		}
		value, hasValue := cmd["value"]
		switch op {
		case "set":
			cur := config
			for i, key := range path {
				if i == len(path)-1 {
					if !hasValue || value == nil {
						cur[key] = map[string]any{}
					} else {
						cur[key] = value
					}
					break
				}
				next, ok := cur[key].(map[string]any)
				if !ok {
					next = map[string]any{}
					cur[key] = next
				}
				cur = next
			}
		case "delete":
			cur := config
			for i, key := range path {
				if i == len(path)-1 {
					delete(cur, key)
					break
				}
				next, ok := cur[key].(map[string]any)
				if !ok {
					break
				}
				cur = next
			}
		}
	}
}

func newFakeClient(t *testing.T, fake *fakeVyos) *VyosClient {
	t.Helper()
	client, err := NewVyosClient(VyosClientOptions{BaseURL: "https://vyos.example.test", APIKey: "test-api-key", Transport: fake})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func newTestLive(t *testing.T, fake *fakeVyos, opts LiveOptions) *LiveService {
	t.Helper()
	if opts.Client == nil {
		opts.Client = newFakeClient(t, fake)
	}
	opts.APIURL = "https://vyos.example.test"
	opts.Site = "上海总部 · HQ"
	opts.Version = "VyOS 1.5 · Circinus"
	if opts.ConfirmSeconds == 0 {
		opts.ConfirmSeconds = 90
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	// Never touch the network from unit tests: unless a test injects its own
	// probe, upstreams report "down" immediately.
	if opts.DNSProbe == nil {
		opts.DNSProbe = func(context.Context, string) error { return errors.New("test probe offline") }
	}
	svc, err := NewLiveService(opts)
	if err != nil {
		t.Fatalf("NewLiveService: %v", err)
	}
	return svc
}

func wantLiveAppErr(t *testing.T, err error, status int, code string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %d/%s, got nil", status, code)
	}
	var appErr *changes.AppError
	if !errors.As(err, &appErr) {
		t.Fatalf("expected *changes.AppError, got %T: %v", err, err)
	}
	if appErr.Status != status || appErr.Code != code {
		t.Fatalf("expected %d/%s, got %d/%s (%s)", status, code, appErr.Status, appErr.Code, appErr.Message)
	}
}

func TestLiveServiceReadEndpoints(t *testing.T) {
	fake := newFakeVyos(t)
	db := newTestDB(t)
	live := newTestLive(t, fake, LiveOptions{DB: db})
	ctx := context.Background()

	overview, err := live.Overview(ctx, "1h")
	if err != nil {
		t.Fatalf("overview: %v", err)
	}
	if overview.Mode != "live" || overview.Traffic.Range != "1h" || overview.Traffic.Series == nil {
		t.Fatalf("unexpected traffic: %+v", overview.Traffic)
	}
	if overview.Router.Hostname != "edge-live" || overview.Router.Version != "VyOS 1.6 · Test" || overview.Router.Model != "VyOS Router" || overview.Router.Site != "上海总部 · HQ" || overview.Router.Timezone != "Asia/Shanghai" || overview.Router.UptimeSeconds != nil {
		t.Fatalf("unexpected router meta: %+v", overview.Router)
	}
	if overview.Health.CPU != nil || overview.Health.Load != nil {
		t.Fatalf("live health must be null metrics: %+v", overview.Health)
	}
	if len(overview.Interfaces) != 3 || len(overview.RecentEvents) != 0 || overview.RecentEvents == nil || len(overview.TopApps) != 0 || overview.TopApps == nil {
		t.Fatalf("unexpected overview collections")
	}
	if overview.Stats.OnlineClients != nil || overview.Stats.TotalClients != nil || overview.Stats.BlockedToday != nil || overview.Stats.ActiveSessions == nil || *overview.Stats.ActiveSessions != 0 {
		t.Fatalf("unexpected live stats: %+v", overview.Stats)
	}
	if live.RouterName() != "edge-live" {
		t.Errorf("RouterName = %q", live.RouterName())
	}

	fw, err := live.Firewall(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if fw.BlockedToday != nil || fw.TotalHits != nil || fw.Stateful != nil {
		t.Fatalf("live firewall telemetry must be null")
	}
	if len(fw.Aliases) != 4 || len(fw.Notices) != 2 || !strings.Contains(fw.Notices[1], "规则来自 VyOS 配置") {
		t.Fatalf("unexpected firewall notices/aliases: %v / %d", fw.Notices, len(fw.Aliases))
	}
	for _, alias := range fw.Aliases {
		if alias.Name == "OFFICE_NETS" && alias.UsedBy != 1 {
			t.Errorf("OFFICE_NETS usedBy = %d", alias.UsedBy)
		}
		if alias.Name == "ADMINS" && alias.UsedBy != 0 {
			t.Errorf("ADMINS usedBy = %d", alias.UsedBy)
		}
	}

	routes, err := live.Routes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(routes.Routes) != 2 || len(routes.Notices) != 1 {
		t.Fatalf("unexpected live routes: %+v", routes)
	}
	nat, err := live.Nat(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(nat.Rules) != 2 || !nat.Masquerade.Enabled || nat.Notices != nil {
		t.Fatalf("unexpected live nat: %+v", nat)
	}
	clients, err := live.Clients(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(clients.Clients) != 0 || clients.Clients == nil || len(clients.QuarantinedIDs) != 0 || clients.QuarantinedIDs == nil || len(clients.Notices) != 1 {
		t.Fatalf("unexpected live clients: %+v", clients)
	}
	dhcp, err := live.DHCP(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(dhcp.Pools) != 1 || len(dhcp.Leases) != 0 || dhcp.Leases == nil || len(dhcp.Reservations) != 2 || len(dhcp.DNSUpstreams) != 2 || len(dhcp.Notices) != 1 {
		t.Fatalf("unexpected live dhcp: %+v", dhcp)
	}
	wg, err := live.WireGuard(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if wg.Mode != "live" || len(wg.Interfaces) != 1 || len(wg.Notices) != 1 {
		t.Fatalf("unexpected live wireguard: %+v", wg)
	}
	sec, err := live.Security(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sec.Score != nil || len(sec.Events) != 0 || sec.Events == nil || len(sec.Controls) != 5 || len(sec.ActiveBlocks) != 1 || sec.Stats.BlockedSources != 1 {
		t.Fatalf("unexpected live security: %+v", sec)
	}
	sys, err := live.System(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(sys.Services) != 6 || sys.Storage.ConfirmSeconds != 120 || sys.Storage.APIEndpoint == nil || *sys.Storage.APIEndpoint != "https://vyos.example.test" || sys.Storage.NetflowPort != nil || len(sys.Notices) != 1 {
		t.Fatalf("unexpected live system: %+v", sys.Storage)
	}
	if sys.Router.Hostname != "edge-live" {
		t.Errorf("system router hostname = %q", sys.Router.Hostname)
	}

	text, err := live.ConfigText(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"super-secret-private-key", "super-secret-password", "radius-secret", "uri-secret"} {
		if strings.Contains(text, secret) {
			t.Errorf("running config leaked %q", secret)
		}
	}
	for _, want := range []string{"set service ssh port '2222'", "private-key '<redacted>'", "password '<redacted>'", "key '<redacted>'", "https://user:<redacted>@example.test/path"} {
		if !strings.Contains(text, want) {
			t.Errorf("redacted config missing %q:\n%s", want, text)
		}
	}

	search, err := live.Search(ctx, "LAN")
	if err != nil {
		t.Fatal(err)
	}
	if len(search.Rules) != 1 || search.Rules[0].Description != "LAN to WAN" || search.Rules[0].Chain != "forward" || search.Rules[0].ID != 10 || search.Rules[0].Action != "accept" {
		t.Errorf("live rule search mismatch: %+v", search.Rules)
	}
	search, _ = live.Search(ctx, "10.30")
	if len(search.Routes) != 1 || search.Routes[0].Destination != "10.30.0.0/24" || search.Routes[0].NextHop != "10.10.10.5" {
		t.Errorf("live route search mismatch: %+v", search.Routes)
	}
	search, _ = live.Search(ctx, "10.88.0.2")
	if len(search.Clients) != 0 {
		t.Errorf("live search must not invent clients")
	}
	search, _ = live.Search(ctx, " ")
	if len(search.Rules)+len(search.Routes)+len(search.Flows)+len(search.Clients) != 0 || search.Clients == nil || search.Rules == nil || search.Routes == nil || search.Flows == nil {
		t.Errorf("empty live search must return empty arrays")
	}

	if err := live.ResolveEvent(ctx, "evt-001", true); err == nil {
		t.Errorf("live ResolveEvent must fail")
	} else {
		wantLiveAppErr(t, err, 404, "NOT_FOUND")
	}
}

func TestLiveErrorMapping(t *testing.T) {
	fake := newFakeVyos(t)
	client, err := NewVyosClient(VyosClientOptions{BaseURL: "https://vyos.example.test", APIKey: "wrong-key", Transport: fake})
	if err != nil {
		t.Fatal(err)
	}
	live, err := NewLiveService(LiveOptions{Client: client, APIURL: "https://vyos.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = live.Overview(context.Background(), "24h")
	wantLiveAppErr(t, err, 502, "AUTH_FAILED")

	fake.failConfig = true
	client2 := newFakeClient(t, fake)
	live2, _ := NewLiveService(LiveOptions{Client: client2, APIURL: "https://vyos.example.test"})
	_, err = live2.Firewall(context.Background())
	wantLiveAppErr(t, err, 502, "HTTP_ERROR")

	// Invalid transport configuration is rejected eagerly.
	if _, err := NewVyosClient(VyosClientOptions{BaseURL: "http://vyos.example.test", AllowHTTP: false}); err == nil {
		t.Errorf("plain http must be rejected unless explicitly allowed")
	}
	if _, err := NewHTTPTransport("ftp://vyos.example.test", TransportOptions{}); err == nil {
		t.Errorf("unsupported scheme must be rejected")
	}
	transport, err := NewHTTPTransport("https://vyos.example.test/api", TransportOptions{TLSInsecure: true})
	if err != nil {
		t.Fatalf("https transport: %v", err)
	}
	if _, err := transport.Get(context.Background(), "https://evil.example.test/steal"); err == nil {
		t.Errorf("cross-origin endpoint must be rejected")
	} else if apiErr, ok := err.(*RouterAPIError); !ok || apiErr.Code != "BAD_ENDPOINT" {
		t.Errorf("expected BAD_ENDPOINT, got %v", err)
	}
}

func TestLivePrepareChangeUsesRunningConfig(t *testing.T) {
	fake := newFakeVyos(t)
	live := newTestLive(t, fake, LiveOptions{})
	ctx := context.Background()

	prepared, err := live.PrepareChange(ctx, json.RawMessage(`{"type":"firewall.rule.add","payload":{"chain":"forward","description":"live rule","action":"drop","protocol":"tcp","source":"10.10.10.0/24","destinationPort":"445","log":true}}`))
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if prepared.Title != "新增防火墙规则 #70" {
		t.Fatalf("unsupported rule 60 must stay reserved, got %s", prepared.Title)
	}
	_, err = live.PrepareChange(ctx, json.RawMessage(`{"type":"nat.rule.add","payload":{"description":"冲突","protocol":"tcp","inboundInterface":"eth0","externalPort":3389,"internalAddress":"10.10.10.99","internalPort":3389}}`))
	wantLiveAppErr(t, err, 409, "PORT_CONFLICT")
	_, err = live.PrepareChange(ctx, json.RawMessage(`{"type":"interface.description.set","payload":{"name":"eth0","description":"WAN · 电信"}}`))
	wantLiveAppErr(t, err, 409, "NO_CHANGE")
	prepared, err = live.PrepareChange(ctx, json.RawMessage(`{"type":"interface.description.set","payload":{"name":"eth0","description":"WAN 新描述"}}`))
	if err != nil {
		t.Fatalf("prepare iface: %v", err)
	}
	if prepared.Title != "修改接口 eth0 描述" || prepared.Operations[0].Value == nil || *prepared.Operations[0].Value != "WAN 新描述" {
		t.Errorf("unexpected iface change: %+v", prepared)
	}
	prepared, err = live.PrepareChange(ctx, json.RawMessage(`{"type":"dhcp.reservation.add","payload":{"hostname":"live-nas","ip":"10.10.10.150","mac":"A8:60:B6:1C:4E:99","networkName":"LAN_OFFICE","subnet":"10.10.10.0/24"}}`))
	if err != nil {
		t.Fatalf("prepare dhcp: %v", err)
	}
	var resPayload changes.DhcpReservationPayload
	if err := prepared.Action.Decode(&resPayload); err != nil {
		t.Fatal(err)
	}
	if resPayload.Reservation.ID != "live-nas" {
		t.Errorf("live reservation id should be the hostname, got %q", resPayload.Reservation.ID)
	}
	want := "static-mapping live-nas mac 'A8:60:B6:1C:4E:99'"
	if !strings.Contains(prepared.Diff, want) {
		t.Errorf("diff missing %q:\n%s", want, prepared.Diff)
	}
	// WireGuard peers can be prepared from running config and the derived public key is available.
	prepared, err = live.PrepareChange(ctx, json.RawMessage(`{"type":"wireguard.peer.delete","payload":{"interface":"wg0","name":"laptop"}}`))
	if err != nil {
		t.Fatalf("prepare wg delete: %v", err)
	}
	if prepared.Risk != "high" {
		t.Errorf("peer delete risk = %s", prepared.Risk)
	}
	// Live client isolation requires an observed client, never an invented inventory.
	_, err = live.PrepareChange(ctx, json.RawMessage(`{"type":"client.block","payload":{"clientId":"guest-iphone"}}`))
	wantLiveAppErr(t, err, 404, "NOT_FOUND")
}

func TestDirectBackendFullChangeWorkflow(t *testing.T) {
	fake := newFakeVyos(t)
	db := newTestDB(t)
	live := newTestLive(t, fake, LiveOptions{DB: db})
	svc := changes.NewService(db, live, changes.Options{ConfirmSeconds: 90, Audit: changes.NewSQLAuditSink(db)})
	env := &testEnv{db: db, svc: svc}
	ctx := context.Background()

	baseline := fake.cloneConfig(t)
	baselineFP, err := ConfigFingerprint(baseline)
	if err != nil {
		t.Fatal(err)
	}

	change := env.stage(t, e2eFirewallAdd)
	applied, err := svc.Apply(ctx, change.ID, adminActor, "127.0.0.1")
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if applied.Status != changes.StatusPendingConfirm {
		t.Fatalf("status = %s", applied.Status)
	}
	fake.mu.Lock()
	if len(fake.configureCalls) != 1 {
		t.Fatalf("configure calls = %d", len(fake.configureCalls))
	}
	call := fake.configureCalls[0]
	fake.mu.Unlock()
	if !call.HasConfirmTTL || call.ConfirmTime != 2 {
		t.Errorf("live confirm window must be 2 minutes for 90s config, got %+v", call)
	}
	// The rule was written with the tagged fields; `log` is a valueless set flag.
	foundLog := false
	foundAction := false
	for _, raw := range call.Commands {
		cmd := raw.(map[string]any)
		path := []string{}
		for _, p := range cmd["path"].([]any) {
			path = append(path, p.(string))
		}
		joined := strings.Join(path, " ")
		if joined == "firewall ipv4 forward filter rule 70 action" && cmd["value"] == "drop" {
			foundAction = true
		}
		if joined == "firewall ipv4 forward filter rule 70 log" {
			if _, hasValue := cmd["value"]; hasValue {
				t.Errorf("valueless log flag must omit value")
			}
			foundLog = true
		}
	}
	if !foundAction || !foundLog {
		t.Errorf("configure payload missing expected ops: action=%v log=%v", foundAction, foundLog)
	}

	// Snapshot is the baseline fingerprint, never the config itself.
	stored := env.state(t)
	if stored.PendingConfirm == nil || stored.PendingConfirm.ID != change.ID {
		t.Fatalf("pending confirm missing: %+v", stored)
	}
	var snapshot string
	if err := db.QueryRow(`SELECT snapshot_json FROM changes WHERE id = ?`, change.ID).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	if snapshot != baselineFP {
		t.Errorf("snapshot = %q, want baseline fingerprint %q", snapshot, baselineFP)
	}
	if strings.Contains(snapshot, "firewall") || strings.Contains(snapshot, "private-key") {
		t.Errorf("snapshot must not embed configuration content")
	}
	// The running config really changed (rule 70 exists now).
	afterApplyFP, _ := ConfigFingerprint(fake.cloneConfig(t))
	if afterApplyFP == baselineFP {
		t.Errorf("apply should have modified the fake running config")
	}

	confirmed := env.confirm(t, change.ID)
	if confirmed.Change.Status != changes.StatusApplied || len(confirmed.Warnings) != 0 {
		t.Fatalf("unexpected confirm: %+v", confirmed)
	}
	fake.mu.Lock()
	if !fake.confirmed || !fake.saved {
		t.Errorf("confirm must call config-file confirm and save")
	}
	fake.mu.Unlock()

	// Second change: interface description, which the commit-confirm expires on.
	iface := env.stage(t, `{"type":"interface.description.set","payload":{"name":"eth0","description":"WAN 新描述"}}`)
	beforeSecond := fake.cloneConfig(t)
	if _, err := svc.Apply(ctx, iface.ID, adminActor, "127.0.0.1"); err != nil {
		t.Fatalf("apply iface: %v", err)
	}
	// VyOS natively rolls back at the commit-confirm deadline.
	fake.setConfig(beforeSecond)
	if err := svc.Expire(ctx, iface.ID); err != nil {
		t.Fatalf("expire: %v", err)
	}
	state := env.state(t)
	var record *changes.ChangeRecord
	for i := range state.History {
		if state.History[i].ID == iface.ID {
			record = &state.History[i]
		}
	}
	if record == nil || record.Status != changes.StatusReverted || record.Note == nil || !strings.Contains(*record.Note, "已自动回滚") {
		t.Fatalf("unexpected expired record: %+v", record)
	}
	if state.PendingConfirm != nil {
		t.Errorf("pendingConfirm should be cleared")
	}

	// Confirmation where save fails still confirms, with a warning recorded.
	third := env.stage(t, `{"type":"route.add","payload":{"destination":"10.40.0.0/24","nextHop":"10.10.10.254","description":"保存失败测试"}}`)
	if _, err := svc.Apply(ctx, third.ID, adminActor, "127.0.0.1"); err != nil {
		t.Fatalf("apply third: %v", err)
	}
	fake.mu.Lock()
	fake.saveErr = errors.New("disk full")
	fake.confirmErr = nil
	fake.mu.Unlock()
	result := env.confirm(t, third.ID)
	if result.Change.Status != changes.StatusApplied || len(result.Warnings) != 1 || !strings.Contains(result.Warnings[0], "写入启动配置失败") {
		t.Fatalf("unexpected warnings: %+v", result)
	}
	if result.Change.Note == nil || !strings.Contains(*result.Change.Note, "写入启动配置失败") {
		t.Errorf("warning not recorded in note: %v", result.Change.Note)
	}
}

func TestDirectBackendConfirmFallbackAndUnverifiedRollback(t *testing.T) {
	fake := newFakeVyos(t)
	client := newFakeClient(t, fake)
	backend := &DirectBackend{Client: client, ConfirmSeconds: 30, Version: func(context.Context) string { return "VyOS 1.4.0" }, PollInterval: 10 * time.Millisecond, PollTimeout: 120 * time.Millisecond}
	ctx := context.Background()
	action := changes.NewAction(changes.ActInterfaceDescSet, changes.InterfaceDescriptionPayload{Name: "eth0", Type: "ethernet", Description: "x"})
	stored := &changes.StoredChange{ChangeRecord: changes.ChangeRecord{Title: "修改接口 eth0 描述"}, Action: action}

	snapshot, err := backend.Apply(ctx, stored)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if snapshot == nil || len(*snapshot) != 64 {
		t.Fatalf("snapshot should be a sha256 fingerprint")
	}
	// Confirm falls back to /configure {op: confirm} when config-file rejects it.
	fake.mu.Lock()
	fake.confirmFallback = true
	fake.mu.Unlock()
	warnings, err := backend.Confirm(ctx, stored, snapshot)
	if err != nil {
		t.Fatalf("confirm with fallback: %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("unexpected warnings: %v", warnings)
	}
	fake.mu.Lock()
	if fake.fallbackConfirms != 1 {
		t.Errorf("expected one fallback confirm call, got %d", fake.fallbackConfirms)
	}
	fake.mu.Unlock()

	// Rollback verification times out when the running config never returns to baseline.
	err = backend.Revert(ctx, stored, snapshot)
	wantLiveAppErr(t, err, 504, "ROLLBACK_UNCONFIRMED")
	// Missing fingerprint is rejected outright.
	err = backend.Revert(ctx, stored, nil)
	wantLiveAppErr(t, err, 502, "ROLLBACK_UNVERIFIED")
}

// fakeGuard is an in-memory GuardClient for exercising GuardBackend mappings.
type fakeGuard struct {
	mu            sync.Mutex
	applyCalls    []guardApplyRecord
	confirmCalls  []string
	rollbackCalls []string
	nextTx        string
	activeTx      string
	applyErr      error
	confirmErr    error
	rollbackErr   error
}

type guardApplyRecord struct {
	Summary string
	Ops     []vyos.Change
}

func (g *fakeGuard) Apply(ctx context.Context, summary string, ops []vyos.Change) (*GuardTx, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.applyErr != nil {
		return nil, g.applyErr
	}
	g.applyCalls = append(g.applyCalls, guardApplyRecord{Summary: summary, Ops: ops})
	if g.nextTx == "" {
		g.nextTx = "tx-" + fmt.Sprint(len(g.applyCalls))
	}
	g.activeTx = g.nextTx
	return &GuardTx{TxID: g.activeTx, State: "probation"}, nil
}

func (g *fakeGuard) Confirm(ctx context.Context, txID string) (*GuardTx, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.confirmCalls = append(g.confirmCalls, txID)
	if g.confirmErr != nil {
		err := g.confirmErr
		g.confirmErr = nil
		return nil, err
	}
	if g.activeTx == "" {
		return nil, &GuardCallError{Code: "NO_ACTIVE_TRANSACTION", Message: "no active transaction"}
	}
	if txID != g.activeTx {
		return nil, &GuardCallError{Code: "TX_MISMATCH", Message: "tx mismatch"}
	}
	g.activeTx = ""
	return &GuardTx{TxID: txID, State: "idle"}, nil
}

func (g *fakeGuard) Rollback(ctx context.Context, txID string) (*GuardTx, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.rollbackCalls = append(g.rollbackCalls, txID)
	if g.rollbackErr != nil {
		return nil, g.rollbackErr
	}
	if g.activeTx == "" {
		return nil, &GuardCallError{Code: "NO_ACTIVE_TRANSACTION", Message: "no active transaction to roll back"}
	}
	if txID != g.activeTx {
		return nil, &GuardCallError{Code: "TX_MISMATCH", Message: "tx mismatch"}
	}
	g.activeTx = ""
	return &GuardTx{TxID: txID, State: "rolled-back"}, nil
}

func TestGuardBackendChangeWorkflow(t *testing.T) {
	fake := newFakeVyos(t)
	guard := &fakeGuard{nextTx: "tx-abc"}
	db := newTestDB(t)
	live := newTestLive(t, fake, LiveOptions{Guard: guard, ConfirmSeconds: 90, DB: db})
	svc := changes.NewService(db, live, changes.Options{ConfirmSeconds: 90, Audit: changes.NewSQLAuditSink(db)})
	env := &testEnv{db: db, svc: svc}
	ctx := context.Background()

	change := env.stage(t, e2eFirewallAdd)
	applied, err := svc.Apply(ctx, change.ID, adminActor, "127.0.0.1")
	if err != nil {
		t.Fatalf("apply via guard: %v", err)
	}
	if applied.Status != changes.StatusPendingConfirm {
		t.Fatalf("status = %s", applied.Status)
	}
	guard.mu.Lock()
	if len(guard.applyCalls) != 1 {
		t.Fatalf("guard apply calls = %d", len(guard.applyCalls))
	}
	rec := guard.applyCalls[0]
	guard.mu.Unlock()
	if rec.Summary != "Vantage API change firewall.rule.add (7 operations)" {
		t.Errorf("guard summary = %q", rec.Summary)
	}
	logFlag := false
	for _, op := range rec.Ops {
		if strings.Join(op.Path, " ") == "firewall ipv4 forward filter rule 70 log" {
			if op.Action != "set" || op.Value != "" {
				t.Errorf("valueless set flag malformed: %+v", op)
			}
			logFlag = true
		}
	}
	if !logFlag || len(rec.Ops) != 7 {
		t.Errorf("guard did not receive structured ops: %+v", rec.Ops)
	}
	// Reads still go to the VyOS API; guardd owns the write path.
	fake.mu.Lock()
	if len(fake.configureCalls) != 0 {
		t.Errorf("direct VyOS configure must not be used when guard is configured")
	}
	fake.mu.Unlock()
	var snapshot string
	if err := db.QueryRow(`SELECT snapshot_json FROM changes WHERE id = ?`, change.ID).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	if snapshot != "tx-abc" {
		t.Errorf("snapshot should carry the guard tx id, got %q", snapshot)
	}
	confirmed := env.confirm(t, change.ID)
	if confirmed.Change.Status != changes.StatusApplied || len(confirmed.Warnings) != 0 {
		t.Fatalf("unexpected guard confirm: %+v", confirmed)
	}
	guard.mu.Lock()
	if len(guard.confirmCalls) != 1 || guard.confirmCalls[0] != "tx-abc" {
		t.Errorf("guard confirm calls = %v", guard.confirmCalls)
	}
	guard.mu.Unlock()

	// guardd reports the confirmation window expired and already rolled back.
	second := env.stage(t, `{"type":"interface.description.set","payload":{"name":"eth0","description":"guard 测试"}}`)
	guard.mu.Lock()
	guard.nextTx = "tx-def"
	guard.mu.Unlock()
	if _, err := svc.Apply(ctx, second.ID, adminActor, "127.0.0.1"); err != nil {
		t.Fatalf("apply second: %v", err)
	}
	guard.mu.Lock()
	guard.confirmErr = &GuardCallError{Code: "CONFIRM_EXPIRED", Message: "expired"}
	guard.activeTx = "" // guardd already rolled back
	guard.mu.Unlock()
	_, err = svc.Confirm(ctx, second.ID, adminActor, "127.0.0.1")
	wantLiveAppErr(t, err, 409, "CONFIRM_EXPIRED")
	state := env.state(t)
	if state.PendingConfirm != nil {
		t.Fatalf("expired guard change should not remain pending")
	}
	var secondRecord *changes.ChangeRecord
	for i := range state.History {
		if state.History[i].ID == second.ID {
			secondRecord = &state.History[i]
		}
	}
	if secondRecord == nil || secondRecord.Status != changes.StatusReverted || secondRecord.Note == nil || !strings.Contains(*secondRecord.Note, "超过确认时限") {
		t.Fatalf("unexpected reverted guard record: %+v", secondRecord)
	}
	guard.mu.Lock()
	if len(guard.rollbackCalls) == 0 || guard.rollbackCalls[len(guard.rollbackCalls)-1] != "tx-def" {
		t.Errorf("expected rollback attempt for expired tx, got %v", guard.rollbackCalls)
	}
	guard.mu.Unlock()

	// guardd unreachable: apply fails with 502 and the change stays staged.
	third := env.stage(t, `{"type":"route.add","payload":{"destination":"10.40.0.0/24","nextHop":"10.10.10.254","description":"guard 不可达测试"}}`)
	guard.mu.Lock()
	guard.applyErr = &GuardCallError{Code: "GUARD_UNREACHABLE", Message: "dial unix /run/vantage/guardd-api.sock: no such file", Transport: true}
	guard.mu.Unlock()
	_, err = svc.Apply(ctx, third.ID, adminActor, "127.0.0.1")
	wantLiveAppErr(t, err, 502, "ROUTER_APPLY_FAILED")
	state = env.state(t)
	if state.PendingConfirm != nil || len(state.Staged) != 1 || state.Staged[0].ID != third.ID {
		t.Fatalf("failed guard apply must leave the change staged: %+v", state)
	}
	var failureCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action = 'change.apply_failed' AND result = 'failure'`).Scan(&failureCount); err != nil {
		t.Fatal(err)
	}
	if failureCount != 1 {
		t.Errorf("expected one change.apply_failed audit entry, got %d", failureCount)
	}
}

func TestGuardBackendErrorMappings(t *testing.T) {
	ctx := context.Background()
	stored := &changes.StoredChange{
		ChangeRecord: changes.ChangeRecord{Title: "测试"},
		Action: changes.NewAction(changes.ActRouteAdd, changes.RoutePayload{Route: changes.StaticRoute{
			Destination: "10.30.0.0/24", NextHop: "10.10.10.254", Description: "测试", Enabled: true,
		}}),
	}
	snapshot := "tx-1"

	guard := &fakeGuard{}
	backend := &GuardBackend{Guard: guard}
	// ACTIVE_TRANSACTION -> 409 CONFIRM_IN_PROGRESS
	guard.applyErr = &GuardCallError{Code: "ACTIVE_TRANSACTION", Message: "active"}
	_, err := backend.Apply(ctx, stored)
	wantLiveAppErr(t, err, 409, "CONFIRM_IN_PROGRESS")
	// INVALID_CHANGE -> 400 VALIDATION_ERROR
	guard.applyErr = &GuardCallError{Code: "INVALID_CHANGE", Message: "bad path"}
	_, err = backend.Apply(ctx, stored)
	wantLiveAppErr(t, err, 400, "VALIDATION_ERROR")
	// other guard errors -> 502 ROUTER_APPLY_FAILED
	guard.applyErr = &GuardCallError{Code: "APPLY_FAILED", Message: "vyos said no"}
	_, err = backend.Apply(ctx, stored)
	wantLiveAppErr(t, err, 502, "ROUTER_APPLY_FAILED")
	// missing tx id -> 502
	guard.applyErr = nil
	backendNoTx := &GuardBackend{Guard: emptyTxGuard{}}
	_, err = backendNoTx.Apply(ctx, stored)
	wantLiveAppErr(t, err, 502, "ROUTER_APPLY_FAILED")

	// confirm with missing snapshot
	_, err = backend.Confirm(ctx, stored, nil)
	wantLiveAppErr(t, err, 502, "ROUTER_CONFIRM_FAILED")
	// TX_MISMATCH -> 409 INVALID_STATE
	guard.confirmErr = &GuardCallError{Code: "TX_MISMATCH", Message: "mismatch"}
	_, err = backend.Confirm(ctx, stored, &snapshot)
	wantLiveAppErr(t, err, 409, "INVALID_STATE")
	// generic guard failure -> 502
	guard.confirmErr = &GuardCallError{Code: "CONFIRM_FAILED", Message: "nope"}
	_, err = backend.Confirm(ctx, stored, &snapshot)
	wantLiveAppErr(t, err, 502, "ROUTER_CONFIRM_FAILED")
	// missing snapshot on revert -> 502 ROLLBACK_UNVERIFIED
	err = backend.Revert(ctx, stored, nil)
	wantLiveAppErr(t, err, 502, "ROLLBACK_UNVERIFIED")
	// rollback TX_MISMATCH -> 502 ROLLBACK_FAILED
	guard.rollbackErr = &GuardCallError{Code: "TX_MISMATCH", Message: "mismatch"}
	err = backend.Revert(ctx, stored, &snapshot)
	wantLiveAppErr(t, err, 502, "ROLLBACK_FAILED")
	// NO_ACTIVE_TRANSACTION counts as already rolled back
	guard.rollbackErr = &GuardCallError{Code: "NO_ACTIVE_TRANSACTION", Message: "none"}
	if err := backend.Revert(ctx, stored, &snapshot); err != nil {
		t.Errorf("already rolled back should not be an error: %v", err)
	}
}

type emptyTxGuard struct{}

func (emptyTxGuard) Apply(context.Context, string, []vyos.Change) (*GuardTx, error) {
	return &GuardTx{}, nil
}
func (emptyTxGuard) Confirm(context.Context, string) (*GuardTx, error)  { return &GuardTx{}, nil }
func (emptyTxGuard) Rollback(context.Context, string) (*GuardTx, error) { return &GuardTx{}, nil }
