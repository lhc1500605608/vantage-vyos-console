package ops

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"vantage/internal/store"
)

func wolBoolPtr(value bool) *bool { return &value }

func newWolTargetTestService(t *testing.T, mode Mode, sender PacketSender, clients ClientDirectoryFunc, clock func() time.Time) (*WolTargetService, *store.Store) {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if clock == nil {
		clock = fixedClock(demoEpoch)
	}
	wol := NewWolService(WolConfig{Mode: mode, Clock: clock, Sender: sender})
	return NewWolTargetService(WolTargetConfig{DB: st.DB(), WOL: wol, Clock: clock, Clients: clients}), st
}

func TestWolTargetCRUDAndPersistence(t *testing.T) {
	ctx := context.Background()
	now := int64(demoEpoch)
	clock := func() time.Time { return time.UnixMilli(now) }
	svc, st := newWolTargetTestService(t, ModeDemo, &captureSender{bytes: 102}, nil, clock)
	if err := st.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema must be idempotent: %v", err)
	}

	created, err := svc.Create(ctx, WolTargetInput{
		Name: strPtr("  书房台式机  "), MAC: strPtr("a8-60-b6-1c-4e-21"), Host: strPtr(" NAS.Lab.Example "),
		Broadcast: strPtr("10.10.10.255"), Interface: strPtr(" br0 "), Note: strPtr(" 晨间任务前唤醒 "),
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	want := WolTarget{
		ID: 1, Name: "书房台式机", MAC: "A8:60:B6:1C:4E:21", Host: strPtr("nas.lab.example"),
		Broadcast: strPtr("10.10.10.255"), Interface: strPtr("br0"), Note: strPtr("晨间任务前唤醒"),
		Enabled: true, CreatedAt: demoEpoch, UpdatedAt: demoEpoch,
	}
	if !reflect.DeepEqual(created, want) {
		t.Fatalf("created target:\n got %#v\nwant %#v", created, want)
	}

	second, err := svc.Create(ctx, WolTargetInput{Name: strPtr("NAS"), MAC: strPtr("00-1a-2b-3c-4d-5e")})
	if err != nil {
		t.Fatalf("Create second: %v", err)
	}
	if second.ID != 2 || second.MAC != "00:1A:2B:3C:4D:5E" || second.Host != nil || second.Broadcast != nil || second.Interface != nil || second.Note != nil || !second.Enabled {
		t.Fatalf("second target: %#v", second)
	}

	for _, mac := range []string{"A8:60:B6:1C:4E:21", "a8-60-b6-1c-4e-21", "a860.b61c.4e21"} {
		_, err := svc.Create(ctx, WolTargetInput{Name: strPtr("重复"), MAC: strPtr(mac)})
		requireOpsError(t, err, 409, "WOL_TARGET_EXISTS")
	}
	list, err := svc.List(ctx)
	if err != nil || len(list) != 2 {
		t.Fatalf("List after duplicates: len=%d err=%v", len(list), err)
	}

	now += 5000
	updated, err := svc.Update(ctx, created.ID, WolTargetInput{
		Name: strPtr("书房主机"), MAC: strPtr("02-00-00-00-00-01"), Host: strPtr(""), Broadcast: strPtr(""),
		Interface: strPtr("  "), Note: strPtr("已改名"), Enabled: wolBoolPtr(false),
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	wantUpdated := WolTarget{
		ID: 1, Name: "书房主机", MAC: "02:00:00:00:00:01", Note: strPtr("已改名"),
		Enabled: false, CreatedAt: demoEpoch, UpdatedAt: demoEpoch + 5000,
	}
	if !reflect.DeepEqual(updated, wantUpdated) {
		t.Fatalf("updated target:\n got %#v\nwant %#v", updated, wantUpdated)
	}

	_, err = svc.Update(ctx, created.ID, WolTargetInput{Name: strPtr("冲突"), MAC: strPtr("00:1A:2B:3C:4D:5E")})
	requireOpsError(t, err, 409, "WOL_TARGET_EXISTS")
	_, err = svc.Update(ctx, 9999, WolTargetInput{Name: strPtr("缺失"), MAC: strPtr("02:00:00:00:00:03")})
	requireOpsError(t, err, 404, "WOL_TARGET_NOT_FOUND")
	_, err = svc.Update(ctx, 0, WolTargetInput{Name: strPtr("缺失"), MAC: strPtr("02:00:00:00:00:03")})
	requireOpsError(t, err, 404, "WOL_TARGET_NOT_FOUND")

	// Omitted enabled keeps the stored value.
	keptEnabled, err := svc.Update(ctx, created.ID, WolTargetInput{Name: strPtr("书房主机"), MAC: strPtr("02:00:00:00:00:01"), Enabled: wolBoolPtr(true)})
	if err != nil || !keptEnabled.Enabled || keptEnabled.Note != nil {
		t.Fatalf("update keeping enabled: %#v err=%v", keptEnabled, err)
	}

	deleted, err := svc.Delete(ctx, second.ID)
	if err != nil || deleted.ID != second.ID || deleted.Name != "NAS" {
		t.Fatalf("Delete: %#v err=%v", deleted, err)
	}
	if _, err := svc.Get(ctx, second.ID); err == nil {
		t.Fatal("deleted target still readable")
	} else {
		requireOpsError(t, err, 404, "WOL_TARGET_NOT_FOUND")
	}
	if _, err := svc.Delete(ctx, second.ID); err == nil {
		t.Fatal("second delete must fail")
	} else {
		requireOpsError(t, err, 404, "WOL_TARGET_NOT_FOUND")
	}
	list, err = svc.List(ctx)
	if err != nil || len(list) != 1 || list[0].ID != created.ID {
		t.Fatalf("List after delete: %#v err=%v", list, err)
	}

	// A fresh process opening the same database sees the row and an idempotent schema.
	path := filepath.Join(t.TempDir(), "vantage.db")
	first, err := store.Open(path)
	if err != nil {
		t.Fatalf("store.Open(file): %v", err)
	}
	firstSvc := NewWolTargetService(WolTargetConfig{DB: first.DB(), WOL: NewWolService(WolConfig{Mode: ModeDemo}), Clock: fixedClock(demoEpoch)})
	persisted, err := firstSvc.Create(ctx, WolTargetInput{Name: strPtr("持久化设备"), MAC: strPtr("02:00:00:00:00:aa")})
	if err != nil {
		t.Fatalf("Create on file store: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close first store: %v", err)
	}
	secondStore, err := store.Open(path)
	if err != nil {
		t.Fatalf("reopen file store: %v", err)
	}
	defer secondStore.Close()
	if err := secondStore.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema on existing database: %v", err)
	}
	secondSvc := NewWolTargetService(WolTargetConfig{DB: secondStore.DB(), WOL: NewWolService(WolConfig{Mode: ModeDemo}), Clock: fixedClock(demoEpoch)})
	reloaded, err := secondSvc.List(ctx)
	if err != nil || len(reloaded) != 1 || reloaded[0].ID != persisted.ID || reloaded[0].Name != "持久化设备" || reloaded[0].MAC != "02:00:00:00:00:AA" {
		t.Fatalf("reloaded targets: %#v err=%v", reloaded, err)
	}
}

func TestWolTargetValidation(t *testing.T) {
	ctx := context.Background()
	svc, _ := newWolTargetTestService(t, ModeDemo, &captureSender{bytes: 102}, nil, nil)
	base := func() WolTargetInput {
		return WolTargetInput{Name: strPtr("NAS"), MAC: strPtr("a8-60-b6-1c-4e-21")}
	}
	with := func(mutate func(*WolTargetInput)) WolTargetInput {
		input := base()
		mutate(&input)
		return input
	}
	cases := []struct {
		name  string
		input WolTargetInput
	}{
		{"missing name", with(func(in *WolTargetInput) { in.Name = nil })},
		{"blank name", with(func(in *WolTargetInput) { in.Name = strPtr("   ") })},
		{"long name", with(func(in *WolTargetInput) { in.Name = strPtr(strings.Repeat("名", wolTargetNameMax+1)) })},
		{"control name", with(func(in *WolTargetInput) { in.Name = strPtr("bad\nname") })},
		{"missing mac", with(func(in *WolTargetInput) { in.MAC = nil })},
		{"blank mac", with(func(in *WolTargetInput) { in.MAC = strPtr("  ") })},
		{"broadcast mac", with(func(in *WolTargetInput) { in.MAC = strPtr("FF:FF:FF:FF:FF:FF") })},
		{"zero mac", with(func(in *WolTargetInput) { in.MAC = strPtr("00:00:00:00:00:00") })},
		{"multicast mac", with(func(in *WolTargetInput) { in.MAC = strPtr("01:00:5E:00:00:01") })},
		{"garbage mac", with(func(in *WolTargetInput) { in.MAC = strPtr("not-a-mac") })},
		{"host injection", with(func(in *WolTargetInput) { in.Host = strPtr("127.0.0.1; whoami") })},
		{"host spaces", with(func(in *WolTargetInput) { in.Host = strPtr("bad host") })},
		{"host too long", with(func(in *WolTargetInput) { in.Host = strPtr(strings.Repeat("a", wolTargetHostMax+1)) })},
		{"broadcast multicast", with(func(in *WolTargetInput) { in.Broadcast = strPtr("239.255.255.255") })},
		{"broadcast unicast", with(func(in *WolTargetInput) { in.Broadcast = strPtr("192.168.1.1") })},
		{"broadcast loopback", with(func(in *WolTargetInput) { in.Broadcast = strPtr("127.0.0.255") })},
		{"broadcast too long", with(func(in *WolTargetInput) { in.Broadcast = strPtr(strings.Repeat("2", 46)) })},
		{"interface injection", with(func(in *WolTargetInput) { in.Interface = strPtr("eth0;reboot") })},
		{"interface leading dash", with(func(in *WolTargetInput) { in.Interface = strPtr("-eth0") })},
		{"interface too long", with(func(in *WolTargetInput) { in.Interface = strPtr(strings.Repeat("e", wolTargetInterfaceMax+1)) })},
		{"note too long", with(func(in *WolTargetInput) { in.Note = strPtr(strings.Repeat("注", wolTargetNoteMax+1)) })},
		{"note control", with(func(in *WolTargetInput) { in.Note = strPtr("line\nbreak") })},
		{"client id too long", with(func(in *WolTargetInput) { in.ClientID = strPtr(strings.Repeat("c", wolTargetClientIDMax+1)) })},
		{"client id control", with(func(in *WolTargetInput) { in.ClientID = strPtr("c\x001") })},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := svc.Create(ctx, tc.input)
			requireOpsError(t, err, 400, "VALIDATION_ERROR")
		})
	}
	if list, err := svc.List(ctx); err != nil || len(list) != 0 {
		t.Fatalf("invalid inputs persisted rows: %#v err=%v", list, err)
	}

	// Optional fields accept empty strings as "not set" and max-length values at the boundary.
	boundary, err := svc.Create(ctx, WolTargetInput{
		Name: strPtr(strings.Repeat("名", wolTargetNameMax)), MAC: strPtr("a8:60:b6:1c:4e:21"),
		Host: strPtr(""), Broadcast: strPtr("   "), Interface: strPtr(""), Note: strPtr(strings.Repeat("注", wolTargetNoteMax)),
	})
	if err != nil {
		t.Fatalf("boundary-length target rejected: %v", err)
	}
	if boundary.Host != nil || boundary.Broadcast != nil || boundary.Interface != nil {
		t.Fatalf("blank optional fields were not cleared: %#v", boundary)
	}

	badBodies := []string{
		``, `[]`, `null`, `"text"`, `{"name":`, `{"name":"NAS","mac":"a8:60:b6:1c:4e:21"} {}`,
		`{"name":1,"mac":"a8:60:b6:1c:4e:21"}`, `{"name":"NAS","mac":true}`, `{"name":"NAS","mac":"a8:60:b6:1c:4e:21","enabled":"yes"}`,
		`{"name":"NAS","mac":"a8:60:b6:1c:4e:21","enabled":null}`, `{"name":"NAS","mac":"a8:60:b6:1c:4e:21","extra":true}`,
		`{"name":"NAS","mac":"a8:60:b6:1c:4e:21","broadcast":12}`, `{"name":"NAS","mac":"a8:60:b6:1c:4e:21","clientId":["c"]}`,
	}
	for _, body := range badBodies {
		if _, err := DecodeWolTargetInput([]byte(body)); err == nil {
			t.Errorf("DecodeWolTargetInput(%q) accepted invalid payload", body)
			continue
		} else {
			requireOpsError(t, err, 400, "VALIDATION_ERROR")
		}
	}
	// Structurally valid payloads with missing/blank identity fields still fail semantic validation.
	for _, body := range []string{`{}`, `{"name":null,"mac":"a8:60:b6:1c:4e:21"}`, `{"name":"NAS","mac":null}`} {
		input, err := DecodeWolTargetInput([]byte(body))
		if err != nil {
			t.Fatalf("DecodeWolTargetInput(%q) = %v", body, err)
		}
		_, err = svc.Create(ctx, input)
		requireOpsError(t, err, 400, "VALIDATION_ERROR")
	}
	valid, err := DecodeWolTargetInput([]byte(`{"name":"NAS","mac":"a8:60:b6:1c:4e:21","host":null,"broadcast":"10.10.10.255","interface":"br0","note":"n","clientId":"c-1","enabled":false}`))
	if err != nil {
		t.Fatalf("valid payload rejected: %v", err)
	}
	if valid.Name == nil || *valid.Name != "NAS" || valid.Host != nil || valid.Broadcast == nil || *valid.Broadcast != "10.10.10.255" ||
		valid.Interface == nil || valid.Note == nil || valid.ClientID == nil || valid.Enabled == nil || *valid.Enabled {
		t.Fatalf("decoded payload: %#v", valid)
	}
}

func TestWolTargetBindingResolution(t *testing.T) {
	ctx := context.Background()
	clients := []ClientBinding{
		{ID: "c-study", Name: "书房台式机", MAC: "a8-60-b6-1c-4e-21", IP: "192.168.1.20", Interface: "br0"},
		{ID: "c-nas", Name: "NAS 存储", MAC: "00-1a-2b-3c-4d-5e", IP: "192.168.1.30"},
		{ID: "c-anon", Name: "", MAC: "02:00:00:00:00:42", IP: "192.168.1.33"},
		{ID: "c-nomac", Name: "无网卡设备", MAC: "", IP: "192.168.1.31"},
		{ID: "c-badmac", Name: "组播地址", MAC: "01:00:5E:00:00:01", IP: "192.168.1.32"},
		{ID: "c-badip", Name: "异常 IP", MAC: "02:00:00:00:00:66", IP: "not an ip"},
		{ID: "c-laptop", Name: "笔记本", MAC: "02:00:00:00:00:31", IP: "192.168.1.40"},
	}
	directoryFails := false
	directory := func(context.Context) ([]ClientBinding, error) {
		if directoryFails {
			return nil, errors.New("lease files unreadable")
		}
		return clients, nil
	}
	svc, _ := newWolTargetTestService(t, ModeDemo, &captureSender{bytes: 102}, directory, nil)

	bound, err := svc.Create(ctx, WolTargetInput{
		ClientID: strPtr("c-study"), MAC: strPtr("02:00:00:00:00:99"), Host: strPtr("10.0.0.5"),
	})
	if err != nil {
		t.Fatalf("Create bound: %v", err)
	}
	if bound.Name != "书房台式机" || bound.MAC != "A8:60:B6:1C:4E:21" || bound.Host == nil || *bound.Host != "192.168.1.20" ||
		bound.ClientID == nil || *bound.ClientID != "c-study" || bound.ClientName == nil || *bound.ClientName != "书房台式机" {
		t.Fatalf("bound target did not take the discovered snapshot: %#v", bound)
	}

	named, err := svc.Create(ctx, WolTargetInput{Name: strPtr("NAS 主机"), ClientID: strPtr("c-nas"), MAC: strPtr("02:00:00:00:00:98")})
	if err != nil {
		t.Fatalf("Create named bound: %v", err)
	}
	if named.Name != "NAS 主机" || named.MAC != "00:1A:2B:3C:4D:5E" || named.Host == nil || *named.Host != "192.168.1.30" || named.ClientName == nil || *named.ClientName != "NAS 存储" {
		t.Fatalf("named bound target: %#v", named)
	}

	anonymous, err := svc.Create(ctx, WolTargetInput{ClientID: strPtr("c-anon")})
	if err != nil {
		t.Fatalf("Create anonymous bound: %v", err)
	}
	if anonymous.Name != "192.168.1.33" || anonymous.MAC != "02:00:00:00:00:42" || anonymous.ClientName == nil || *anonymous.ClientName != "192.168.1.33" {
		t.Fatalf("anonymous bound target: %#v", anonymous)
	}

	fallbackHost, err := svc.Create(ctx, WolTargetInput{ClientID: strPtr("c-badip"), Host: strPtr("NAS.Local")})
	if err != nil {
		t.Fatalf("Create bad-ip bound: %v", err)
	}
	if fallbackHost.MAC != "02:00:00:00:00:66" || fallbackHost.Host == nil || *fallbackHost.Host != "nas.local" {
		t.Fatalf("bad-ip bound target host fallback: %#v", fallbackHost)
	}

	for _, clientID := range []string{"ghost"} {
		_, err := svc.Create(ctx, WolTargetInput{Name: strPtr("幽灵"), ClientID: strPtr(clientID)})
		requireOpsError(t, err, 400, "WOL_CLIENT_NOT_FOUND")
	}
	for _, clientID := range []string{"c-nomac", "c-badmac"} {
		_, err := svc.Create(ctx, WolTargetInput{Name: strPtr("无效"), ClientID: strPtr(clientID)})
		requireOpsError(t, err, 400, "WOL_CLIENT_NO_MAC")
	}

	// While the bound client is undiscovered, edits keep the snapshot and ignore request MAC/IP overrides for MAC.
	directoryFails = true
	offlineEdited, err := svc.Update(ctx, bound.ID, WolTargetInput{
		Name: strPtr("书房主机"), MAC: strPtr("02:00:00:00:00:77"), Host: strPtr("study.lan"), Note: strPtr("离线编辑"),
		ClientID: strPtr("c-study"),
	})
	if err != nil {
		t.Fatalf("Update bound while directory fails: %v", err)
	}
	if offlineEdited.MAC != "A8:60:B6:1C:4E:21" || offlineEdited.Host == nil || *offlineEdited.Host != "study.lan" ||
		offlineEdited.ClientID == nil || *offlineEdited.ClientID != "c-study" || offlineEdited.ClientName == nil || *offlineEdited.ClientName != "书房台式机" {
		t.Fatalf("offline bound update: %#v", offlineEdited)
	}
	offlineHostKept, err := svc.Update(ctx, bound.ID, WolTargetInput{Name: strPtr("书房主机"), MAC: strPtr("02:00:00:00:00:77"), ClientID: strPtr("c-study")})
	if err != nil {
		t.Fatalf("Update bound keeping host: %v", err)
	}
	if offlineHostKept.Host == nil || *offlineHostKept.Host != "study.lan" || offlineHostKept.MAC != "A8:60:B6:1C:4E:21" {
		t.Fatalf("offline bound update lost snapshot host: %#v", offlineHostKept)
	}

	// Once the client is discovered again its fresh MAC/IP are authoritative.
	directoryFails = false
	clients[0].MAC = "a8-60-b6-1c-4e-99"
	clients[0].IP = "192.168.1.99"
	clients[0].Name = "书房台式机 II"
	refreshed, err := svc.Update(ctx, bound.ID, WolTargetInput{
		Name: strPtr("书房主机"), MAC: strPtr("02:00:00:00:00:77"), Host: strPtr("spoofed.invalid"), ClientID: strPtr("c-study"),
	})
	if err != nil {
		t.Fatalf("Update bound after rediscovery: %v", err)
	}
	if refreshed.MAC != "A8:60:B6:1C:4E:99" || refreshed.Host == nil || *refreshed.Host != "192.168.1.99" ||
		refreshed.ClientName == nil || *refreshed.ClientName != "书房台式机 II" || refreshed.Name != "书房主机" {
		t.Fatalf("refreshed bound snapshot: %#v", refreshed)
	}

	// Switching the binding requires the new client to resolve.
	_, err = svc.Update(ctx, bound.ID, WolTargetInput{Name: strPtr("书房主机"), ClientID: strPtr("ghost")})
	requireOpsError(t, err, 400, "WOL_CLIENT_NOT_FOUND")
	// Binding a second target to a client whose MAC is already saved is rejected by the unique MAC rule.
	_, err = svc.Update(ctx, bound.ID, WolTargetInput{Name: strPtr("书房主机"), ClientID: strPtr("c-nas")})
	requireOpsError(t, err, 409, "WOL_TARGET_EXISTS")
	switched, err := svc.Update(ctx, bound.ID, WolTargetInput{Name: strPtr("书房主机"), MAC: strPtr("02:00:00:00:00:77"), Host: strPtr("old.invalid"), ClientID: strPtr("c-laptop")})
	if err != nil {
		t.Fatalf("Update switching binding: %v", err)
	}
	if switched.MAC != "02:00:00:00:00:31" || switched.Host == nil || *switched.Host != "192.168.1.40" ||
		switched.ClientID == nil || *switched.ClientID != "c-laptop" || switched.ClientName == nil || *switched.ClientName != "笔记本" {
		t.Fatalf("switched binding snapshot: %#v", switched)
	}

	// Clearing clientId unbinds and then requires a manual MAC.
	_, err = svc.Update(ctx, bound.ID, WolTargetInput{Name: strPtr("书房主机")})
	requireOpsError(t, err, 400, "VALIDATION_ERROR")
	unbound, err := svc.Update(ctx, bound.ID, WolTargetInput{Name: strPtr("书房主机"), MAC: strPtr("02:00:00:00:00:55"), Host: strPtr("")})
	if err != nil {
		t.Fatalf("Update unbind: %v", err)
	}
	if unbound.MAC != "02:00:00:00:00:55" || unbound.Host != nil || unbound.ClientID != nil || unbound.ClientName != nil {
		t.Fatalf("unbound target: %#v", unbound)
	}

	// A missing or failing directory cannot be used for a new binding.
	noDirectory, _ := newWolTargetTestService(t, ModeDemo, &captureSender{bytes: 102}, nil, nil)
	_, err = noDirectory.Create(ctx, WolTargetInput{Name: strPtr("绑定"), ClientID: strPtr("c-study")})
	requireOpsError(t, err, 503, "WOL_CLIENT_DIRECTORY_UNAVAILABLE")
	failing, _ := newWolTargetTestService(t, ModeDemo, &captureSender{bytes: 102}, func(context.Context) ([]ClientBinding, error) {
		return nil, errors.New("boom")
	}, nil)
	_, err = failing.Create(ctx, WolTargetInput{Name: strPtr("绑定"), ClientID: strPtr("c-study")})
	requireOpsError(t, err, 503, "WOL_CLIENT_DIRECTORY_UNAVAILABLE")
}

func TestWolTargetWakeRecordsAndSenderModes(t *testing.T) {
	ctx := context.Background()
	demoSender := &captureSender{bytes: 102}
	demoSvc, _ := newWolTargetTestService(t, ModeDemo, demoSender, nil, nil)
	demoTarget, err := demoSvc.Create(ctx, WolTargetInput{Name: strPtr("NAS"), MAC: strPtr("a8:60:b6:1c:4e:21"), Broadcast: strPtr("10.10.10.255")})
	if err != nil {
		t.Fatal(err)
	}
	woken, result, err := demoSvc.Wake(ctx, demoTarget.ID)
	if err != nil {
		t.Fatalf("demo Wake: %v", err)
	}
	if demoSender.calls != 0 {
		t.Fatalf("demo Wake invoked the real sender %d times", demoSender.calls)
	}
	wantResult := WolResult{
		MAC: "A8:60:B6:1C:4E:21", Broadcast: "10.10.10.255", Port: 9, OK: true, Simulated: true, BytesSent: 0,
		StartedAt: demoEpoch, DurationMs: 12,
		Summary: "演示模拟：已生成发往 10.10.10.255:9 的 102 字节魔术包（未发送真实网络包）。",
		Warning: "请确认目标网卡已启用 Wake-on-LAN，且演示结果不代表设备真实唤醒。",
	}
	if !reflect.DeepEqual(result, wantResult) {
		t.Fatalf("demo wake result:\n got %#v\nwant %#v", result, wantResult)
	}
	if woken.LastWakeAt == nil || *woken.LastWakeAt != demoEpoch || woken.LastWakeOK == nil || !*woken.LastWakeOK ||
		woken.LastWakeSimulated == nil || !*woken.LastWakeSimulated || woken.LastWakeBytes == nil || *woken.LastWakeBytes != 0 ||
		woken.LastWakeSummary == nil || *woken.LastWakeSummary != wantResult.Summary || woken.UpdatedAt != demoEpoch {
		t.Fatalf("demo wake record: %#v", woken)
	}
	stored, err := demoSvc.Get(ctx, demoTarget.ID)
	if err != nil || !reflect.DeepEqual(stored, woken) {
		t.Fatalf("demo wake record not persisted:\n got %#v\nwant %#v err=%v", stored, woken, err)
	}

	// Live mode sends exactly one 102-byte packet and records its receipt.
	now := int64(demoEpoch)
	clock := func() time.Time { return time.UnixMilli(now) }
	liveSender := &captureSender{bytes: 102}
	liveSvc, _ := newWolTargetTestService(t, ModeLive, liveSender, nil, clock)
	liveTarget, err := liveSvc.Create(ctx, WolTargetInput{Name: strPtr("Desktop"), MAC: strPtr("a8-60-b6-1c-4e-21")})
	if err != nil {
		t.Fatal(err)
	}
	now += 1000
	liveWoken, liveResult, err := liveSvc.Wake(ctx, liveTarget.ID)
	if err != nil {
		t.Fatalf("live Wake: %v", err)
	}
	if liveSender.calls != 1 || liveSender.broadcast != "255.255.255.255" || liveSender.port != 9 || len(liveSender.packet) != 102 {
		t.Fatalf("live sender invocation: calls=%d target=%s:%d packet=%d", liveSender.calls, liveSender.broadcast, liveSender.port, len(liveSender.packet))
	}
	if liveResult.MAC != "A8:60:B6:1C:4E:21" || liveResult.Broadcast != "255.255.255.255" || liveResult.OK != true || liveResult.Simulated || liveResult.BytesSent != 102 {
		t.Fatalf("live wake result: %#v", liveResult)
	}
	if !strings.Contains(liveResult.Summary, "已向 255.255.255.255:9 发送 102 字节 Wake-on-LAN 魔术包。") {
		t.Fatalf("live wake summary: %q", liveResult.Summary)
	}
	if liveWoken.LastWakeAt == nil || *liveWoken.LastWakeAt != demoEpoch+1000 || liveWoken.LastWakeOK == nil || !*liveWoken.LastWakeOK ||
		liveWoken.LastWakeSimulated == nil || *liveWoken.LastWakeSimulated || liveWoken.LastWakeBytes == nil || *liveWoken.LastWakeBytes != 102 ||
		liveWoken.LastWakeSummary == nil || *liveWoken.LastWakeSummary != liveResult.Summary || liveWoken.UpdatedAt != demoEpoch {
		t.Fatalf("live wake record: %#v", liveWoken)
	}

	// Directed broadcast override is used verbatim.
	override, err := liveSvc.Create(ctx, WolTargetInput{Name: strPtr("NAS"), MAC: strPtr("00:1a:2b:3c:4d:5e"), Broadcast: strPtr("10.10.10.255")})
	if err != nil {
		t.Fatal(err)
	}
	if _, overrideResult, err := liveSvc.Wake(ctx, override.ID); err != nil || liveSender.broadcast != "10.10.10.255" || overrideResult.Broadcast != "10.10.10.255" {
		t.Fatalf("directed broadcast wake: broadcast=%q result=%#v err=%v", liveSender.broadcast, overrideResult, err)
	}

	// Send failure is recorded as a failed wake and surfaced as WOL_SEND_FAILED.
	failNow := int64(demoEpoch + 2000)
	failSender := &captureSender{err: errors.New("network down")}
	failSvc, _ := newWolTargetTestService(t, ModeLive, failSender, nil, func() time.Time { return time.UnixMilli(failNow) })
	failTarget, err := failSvc.Create(ctx, WolTargetInput{Name: strPtr("Offline"), MAC: strPtr("02:00:00:00:00:10")})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = failSvc.Wake(ctx, failTarget.ID)
	requireOpsError(t, err, 502, "WOL_SEND_FAILED")
	failed, err := failSvc.Get(ctx, failTarget.ID)
	if err != nil {
		t.Fatal(err)
	}
	if failed.LastWakeAt == nil || *failed.LastWakeAt != failNow || failed.LastWakeOK == nil || *failed.LastWakeOK ||
		failed.LastWakeSimulated == nil || *failed.LastWakeSimulated || failed.LastWakeBytes != nil ||
		failed.LastWakeSummary == nil || *failed.LastWakeSummary != "发送唤醒包失败：network down" {
		t.Fatalf("failed wake record: %#v", failed)
	}

	// Disabled targets never reach the sender and do not overwrite their wake record.
	disabled, err := failSvc.Create(ctx, WolTargetInput{Name: strPtr("Disabled"), MAC: strPtr("02:00:00:00:00:11"), Enabled: wolBoolPtr(false)})
	if err != nil {
		t.Fatal(err)
	}
	callsBefore := failSender.calls
	_, _, err = failSvc.Wake(ctx, disabled.ID)
	requireOpsError(t, err, 409, "WOL_TARGET_DISABLED")
	if failSender.calls != callsBefore {
		t.Fatalf("disabled target invoked sender: %d -> %d", callsBefore, failSender.calls)
	}
	storedDisabled, err := failSvc.Get(ctx, disabled.ID)
	if err != nil || storedDisabled.LastWakeAt != nil || storedDisabled.LastWakeOK != nil || storedDisabled.LastWakeSummary != nil {
		t.Fatalf("disabled target wake record changed: %#v err=%v", storedDisabled, err)
	}

	_, _, err = failSvc.Wake(ctx, 424242)
	requireOpsError(t, err, 404, "WOL_TARGET_NOT_FOUND")
	if failSender.calls != callsBefore {
		t.Fatalf("missing target invoked sender")
	}
}

func TestWolTargetLimit(t *testing.T) {
	ctx := context.Background()
	svc, _ := newWolTargetTestService(t, ModeDemo, &captureSender{}, nil, nil)
	for index := 0; index < wolTargetsMax; index++ {
		mac := fmt.Sprintf("02:00:00:00:%02X:%02X", index/256, index%256)
		if _, err := svc.Create(ctx, WolTargetInput{Name: strPtr(fmt.Sprintf("设备 %d", index)), MAC: &mac}); err != nil {
			t.Fatalf("create target %d: %v", index, err)
		}
	}
	_, err := svc.Create(ctx, WolTargetInput{Name: strPtr("超额"), MAC: strPtr("02:00:00:00:01:00")})
	requireOpsError(t, err, 409, "WOL_TARGET_LIMIT")
	list, err := svc.List(ctx)
	if err != nil || len(list) != wolTargetsMax {
		t.Fatalf("list at limit: len=%d err=%v", len(list), err)
	}
	if _, err := svc.Delete(ctx, list[0].ID); err != nil {
		t.Fatalf("delete to free a slot: %v", err)
	}
	if _, err := svc.Create(ctx, WolTargetInput{Name: strPtr("新设备"), MAC: strPtr("02:00:00:00:01:00")}); err != nil {
		t.Fatalf("create after freeing a slot: %v", err)
	}
}
