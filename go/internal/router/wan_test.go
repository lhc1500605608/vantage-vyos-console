package router

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"vantage/internal/changes"
	"vantage/internal/hostfacts"
)

const wanProductionConfigJSON = `{
  "interfaces": {
    "pppoe": {
      "pppoe0": {
        "description": "WAN 电信 PPPoE",
        "source-interface": "eth0",
        "default-route": "auto",
        "mtu": "1492",
        "dial-on-demand": "60",
        "ipv6": {"enable": {}},
        "address": ["203.0.113.7/32", "240e:3b7:1234:5678:aaaa:bbbb:cccc:dddd/128"],
        "authentication": {"user": "telecom-user-secret", "password": "telecom-pass-secret"},
        "wireguard": {"private-key": "private-key-secret"},
        "mystery-option": "unknown-raw-value"
      },
      "pppoe1": {
        "description": "WAN 联通 PPPoE（备用）",
        "source-interface": "eth0",
        "default-route": "auto",
        "mtu": "1492",
        "dial-on-demand": "30",
        "ipv6": {"disable": {}},
        "authentication": {"user": "unicom-user-secret", "password": "unicom-pass-secret"},
        "disable": {}
      }
    }
  }
}`

var wanForbiddenSecrets = []string{
	"telecom-user-secret", "telecom-pass-secret",
	"unicom-user-secret", "unicom-pass-secret",
	"private-key-secret", "unknown-raw-value",
}

func wanLiveForTest(t *testing.T, configJSON string, mutate func(*LiveOptions)) *LiveService {
	t.Helper()
	fake := newFakeVyos(t)
	fake.setConfig(decodeTestConfig(t, configJSON))
	opts := LiveOptions{
		Facts: fixtureFacts(t),
		Now:   func() time.Time { return fixtureNow },
	}
	if mutate != nil {
		mutate(&opts)
	}
	return newTestLive(t, fake, opts)
}

func wanSessionByName(t *testing.T, sessions []WanSession, name string) WanSession {
	t.Helper()
	for _, session := range sessions {
		if session.Name == name {
			return session
		}
	}
	t.Fatalf("WAN session %q not found in %d entries", name, len(sessions))
	return WanSession{}
}

func wanTestSession(name string, enabled bool) WanSession {
	return WanSession{
		Name: name, Kind: WanKindPppoe, Enabled: enabled, AuthRedacted: true,
		ConfiguredIPv4: []string{}, ConfiguredIPv6: []string{},
		Runtime: WanRuntime{Available: false, Addresses: []string{}},
		Health:  WanHealthUnknown, Reasons: []string{},
	}
}

func wanTestInterface(name, operStatus string, addresses ...InterfaceAddress) InterfaceInfo {
	return InterfaceInfo{
		InterfaceInfo:    changes.InterfaceInfo{Name: name, OperStatus: operStatus},
		RuntimeAvailable: true,
		RuntimePresent:   true,
		RuntimeAddresses: addresses,
	}
}

func wanTestAddress(local, cidr, scope string, prefixLen int) InterfaceAddress {
	return InterfaceAddress{
		Local: local, CIDR: cidr, Scope: scope, PrefixLen: &prefixLen,
	}
}

func TestParsePppoeSessionsProductionShape(t *testing.T) {
	config := decodeTestConfig(t, wanProductionConfigJSON)
	sessions := parsePppoeSessions(config)
	if len(sessions) != 2 {
		t.Fatalf("sessions = %d, want 2", len(sessions))
	}
	p0, p1 := sessions[0], sessions[1]
	if p0.Name != "pppoe0" || p1.Name != "pppoe1" {
		t.Fatalf("session order = %s,%s, want pppoe0,pppoe1", p0.Name, p1.Name)
	}
	if p0.Kind != "pppoe" || !p0.Enabled || p0.Description != "WAN 电信 PPPoE" || p0.SourceInterface != "eth0" {
		t.Errorf("pppoe0 basics mismatch: %+v", p0)
	}
	if !p0.HasUsername || !p0.HasPasswordConfigured || !p0.AuthRedacted {
		t.Errorf("pppoe0 auth flags mismatch: hasUsername=%v hasPassword=%v authRedacted=%v", p0.HasUsername, p0.HasPasswordConfigured, p0.AuthRedacted)
	}
	if p0.DefaultRoute == nil || *p0.DefaultRoute != "auto" {
		t.Errorf("pppoe0 defaultRoute = %v, want auto", p0.DefaultRoute)
	}
	if p0.MTU == nil || *p0.MTU != 1492 {
		t.Errorf("pppoe0 mtu = %v, want 1492", p0.MTU)
	}
	if p0.DialOnDemandSeconds == nil || *p0.DialOnDemandSeconds != 60 {
		t.Errorf("pppoe0 dialOnDemandSeconds = %v, want 60", p0.DialOnDemandSeconds)
	}
	if p0.IPv6Enabled == nil || !*p0.IPv6Enabled {
		t.Errorf("pppoe0 ipv6Enabled = %v, want true", p0.IPv6Enabled)
	}
	if strings.Join(p0.ConfiguredIPv4, ",") != "203.0.113.7/32" || strings.Join(p0.ConfiguredIPv6, ",") != "240e:3b7:1234:5678:aaaa:bbbb:cccc:dddd/128" {
		t.Errorf("pppoe0 configured addresses mismatch: v4=%v v6=%v", p0.ConfiguredIPv4, p0.ConfiguredIPv6)
	}
	if p0.Runtime.Available || p0.DefaultEgress || p0.Health != WanHealthUnknown {
		t.Errorf("parser must leave runtime-dependent fields unset: %+v", p0)
	}

	if p1.Enabled {
		t.Errorf("pppoe1 must be disabled: %+v", p1)
	}
	if !p1.HasUsername || !p1.HasPasswordConfigured || !p1.AuthRedacted {
		t.Errorf("pppoe1 auth flags mismatch: %+v", p1)
	}
	if p1.DefaultRoute == nil || *p1.DefaultRoute != "auto" || p1.MTU == nil || *p1.MTU != 1492 {
		t.Errorf("pppoe1 config mismatch: %+v", p1)
	}
	if p1.DialOnDemandSeconds == nil || *p1.DialOnDemandSeconds != 30 {
		t.Errorf("pppoe1 dialOnDemandSeconds = %v, want 30", p1.DialOnDemandSeconds)
	}
	if p1.IPv6Enabled == nil || *p1.IPv6Enabled {
		t.Errorf("pppoe1 ipv6Enabled = %v, want false", p1.IPv6Enabled)
	}
	if p1.ConfiguredIPv4 == nil || len(p1.ConfiguredIPv4) != 0 || p1.ConfiguredIPv6 == nil || len(p1.ConfiguredIPv6) != 0 {
		t.Errorf("pppoe1 configured address arrays must be empty non-nil: %+v", p1)
	}

	raw, err := json.Marshal(sessions)
	if err != nil {
		t.Fatalf("marshal sessions: %v", err)
	}
	body := string(raw)
	for _, forbidden := range append(append([]string{}, wanForbiddenSecrets...), `"authentication"`, `"password":`, `"user":`, `"private-key"`, `"mystery-option"`, `"disable"`) {
		if strings.Contains(body, forbidden) {
			t.Errorf("serialized sessions leaked %q: %s", forbidden, body)
		}
	}
}

func TestParsePppoeRollingSyntaxAndLegacyCompat(t *testing.T) {
	const rolling = `{"interfaces":{"pppoe":{
		"pppoe2":{"description":"dial on demand","source-interface":"eth1","mtu":"1492","connect-on-demand":{},"idle-timeout":"120","holdoff":"45","no-default-route":{},"ipv6":{"address":{"autoconf":{}}},"authentication":{"username":"rolling-user-secret","password":"rolling-pass-secret"}},
		"pppoe3":{"description":"persistent default","source-interface":"eth1","default-route-distance":"220","holdoff":"15","authentication":{"username":"second-user-secret","password":"second-pass-secret"}}
	}}}`
	sessions := parsePppoeSessions(decodeTestConfig(t, rolling))
	if len(sessions) != 2 {
		t.Fatalf("sessions=%d", len(sessions))
	}
	p2, p3 := sessions[0], sessions[1]
	if p2.Name != "pppoe2" || p2.DefaultRoute == nil || *p2.DefaultRoute != "none" {
		t.Fatalf("rolling no-default-route not modeled: %+v", p2)
	}
	if p2.DialOnDemandSeconds == nil || *p2.DialOnDemandSeconds != 120 || p2.HoldoffSeconds == nil || *p2.HoldoffSeconds != 45 {
		t.Fatalf("rolling on-demand/idle/holdoff not modeled: %+v", p2)
	}
	if p2.DefaultRouteDistance != nil || p2.IPv6Enabled == nil || !*p2.IPv6Enabled {
		t.Fatalf("rolling no-default-route distance/ipv6 mismatch: %+v", p2)
	}
	if !p2.HasUsername || !p2.HasPasswordConfigured {
		t.Fatalf("rolling authentication username/password flags missing: %+v", p2)
	}
	if p3.DefaultRoute == nil || *p3.DefaultRoute != "auto" || p3.DefaultRouteDistance == nil || *p3.DefaultRouteDistance != 220 {
		t.Fatalf("rolling default route/distance mismatch: %+v", p3)
	}
	if p3.DialOnDemandSeconds != nil || p3.HoldoffSeconds == nil || *p3.HoldoffSeconds != 15 {
		t.Fatalf("rolling persistent/holdoff mismatch: %+v", p3)
	}
	for _, forbidden := range []string{"rolling-user-secret", "rolling-pass-secret", "second-user-secret", "second-pass-secret"} {
		if strings.Contains(mustJSON(t, sessions), forbidden) {
			t.Fatalf("rolling WAN model leaked credential %q", forbidden)
		}
	}
	// Legacy default-route/dial-on-demand fixture remains supported.
	legacy := parsePppoeSessions(decodeTestConfig(t, wanProductionConfigJSON))
	if len(legacy) != 2 || legacy[0].DefaultRoute == nil || *legacy[0].DefaultRoute != "auto" || legacy[0].DialOnDemandSeconds == nil || *legacy[0].DialOnDemandSeconds != 60 {
		t.Fatalf("legacy fixture compatibility regressed: %+v", legacy)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestLiveWanProductionTopology(t *testing.T) {
	live := wanLiveForTest(t, wanProductionConfigJSON, nil)
	data, err := live.Wan(context.Background())
	if err != nil {
		t.Fatalf("Wan: %v", err)
	}
	if data.Mode != changes.ModeLive || data.GeneratedAt != fixtureNow.UnixMilli() {
		t.Errorf("mode/generatedAt = %q/%d", data.Mode, data.GeneratedAt)
	}
	summary := data.Summary
	if summary.Total != 2 || summary.Enabled != 1 || summary.Connected != 1 || summary.Disconnected != 0 {
		t.Errorf("summary counts mismatch: %+v", summary)
	}
	if !summary.MultiWan || !summary.RuntimeAvailable {
		t.Errorf("summary flags mismatch: multiWan=%v runtimeAvailable=%v", summary.MultiWan, summary.RuntimeAvailable)
	}
	if strings.Join(summary.DefaultEgressInterfaces, ",") != "br0,eth0,pppoe0" {
		t.Errorf("defaultEgressInterfaces = %v", summary.DefaultEgressInterfaces)
	}
	if strings.Join(summary.DefaultEgressV6, ",") != "eth0,pppoe0" {
		t.Errorf("defaultEgressV6 = %v", summary.DefaultEgressV6)
	}
	capability := data.Capabilities
	if !capability.Write || !capability.SessionSettings || capability.SessionCreate || !capability.SessionDelete || capability.Credentials || capability.LoadBalancing || !strings.Contains(capability.Reason, "Vault 不可用") || !strings.Contains(capability.Reason, "支持删除已禁用") {
		t.Errorf("live partial-write capabilities mismatch: %+v", capability)
	}

	if len(data.Sessions) != 2 {
		t.Fatalf("sessions = %d, want 2", len(data.Sessions))
	}
	p0 := wanSessionByName(t, data.Sessions, "pppoe0")
	if p0.Kind != "pppoe" || !p0.Enabled || !p0.AuthRedacted || !p0.HasUsername || !p0.HasPasswordConfigured {
		t.Errorf("pppoe0 config fields mismatch: %+v", p0)
	}
	if p0.DefaultRoute == nil || *p0.DefaultRoute != "auto" || p0.MTU == nil || *p0.MTU != 1492 {
		t.Errorf("pppoe0 route/mtu mismatch: %+v", p0)
	}
	if !p0.DefaultEgress || p0.Health != WanHealthConnected || len(p0.Reasons) != 0 {
		t.Errorf("pppoe0 posture mismatch: defaultEgress=%v health=%s reasons=%v", p0.DefaultEgress, p0.Health, p0.Reasons)
	}
	rt := p0.Runtime
	if !rt.Available || rt.Up == nil || !*rt.Up || rt.LowerUp == nil || !*rt.LowerUp {
		t.Errorf("pppoe0 runtime flags mismatch: %+v", rt)
	}
	if rt.OperState == nil || *rt.OperState != "unknown" {
		t.Errorf("pppoe0 operState = %v, want raw kernel value unknown", rt.OperState)
	}
	if len(rt.Addresses) != 3 {
		t.Errorf("pppoe0 runtime addresses = %v, want 3 (IPv4 + IPv6 + link-local)", rt.Addresses)
	}
	for _, want := range []string{"203.0.113.7/32", "240e:3b7:1234:5678:aaaa:bbbb:cccc:dddd/128", "fe80::2e0:67ff:fe12:3456/64"} {
		if !sliceHasString(rt.Addresses, want) {
			t.Errorf("pppoe0 runtime addresses missing %q: %v", want, rt.Addresses)
		}
	}
	if rt.RxBytes == nil || *rt.RxBytes != float64(7321448000) || rt.TxBytes == nil || *rt.TxBytes != float64(4121448000) {
		t.Errorf("pppoe0 byte counters mismatch: %+v", rt)
	}
	if rt.RxErrors == nil || *rt.RxErrors != 0 || rt.TxErrors == nil || *rt.TxErrors != 1 ||
		rt.RxDrops == nil || *rt.RxDrops != 12 || rt.TxDrops == nil || *rt.TxDrops != 3 {
		t.Errorf("pppoe0 error/drop counters mismatch: %+v", rt)
	}
	if rt.RxBps != nil || rt.TxBps != nil {
		t.Errorf("first observation must not fabricate rates: rxBps=%v txBps=%v", rt.RxBps, rt.TxBps)
	}

	p1 := wanSessionByName(t, data.Sessions, "pppoe1")
	if p1.Enabled || p1.Health != WanHealthDisabled || p1.DefaultEgress || len(p1.Reasons) == 0 {
		t.Errorf("pppoe1 must be disabled: enabled=%v health=%s defaultEgress=%v reasons=%v", p1.Enabled, p1.Health, p1.DefaultEgress, p1.Reasons)
	}
	if p1.IPv6Enabled == nil || *p1.IPv6Enabled {
		t.Errorf("pppoe1 ipv6Enabled = %v, want false", p1.IPv6Enabled)
	}
	if !p1.Runtime.Available || p1.Runtime.Up == nil || !*p1.Runtime.Up {
		t.Errorf("pppoe1 runtime should still be observed while disabled: %+v", p1.Runtime)
	}

	joined := strings.Join(data.Notices, "\n")
	for _, want := range []string{"变更中心", "guardd", "多 WAN 判定：true", "启用 PPPoE 会话 1 个（<2）", "存在多个内核默认出口"} {
		if !strings.Contains(joined, want) {
			t.Errorf("notices missing %q:\n%s", want, joined)
		}
	}
}

func TestWanHTTPDemoAuthAndShape(t *testing.T) {
	ts, client := newTestHTTPServer(t, nil)
	base := ts.URL

	status, body := doRequest(t, client, http.MethodGet, base+"/api/wan", nil)
	mustStatus(t, status, 401, body, "anonymous wan")

	loginAs(t, client, base, "viewer", "view-demo")
	status, body = doRequest(t, client, http.MethodGet, base+"/api/wan", nil)
	mustStatus(t, status, 200, body, "viewer wan")
	if !json.Valid(body) {
		t.Fatalf("wan returned invalid JSON: %s", body)
	}
	payload := decodeMap(t, body)
	if payload["mode"] != "demo" {
		t.Errorf("wan mode = %v, want demo", payload["mode"])
	}
	if _, ok := payload["generatedAt"].(float64); !ok {
		t.Errorf("generatedAt must be numeric: %v", payload["generatedAt"])
	}
	summary, ok := payload["summary"].(map[string]any)
	if !ok {
		t.Fatalf("summary missing: %v", payload["summary"])
	}
	for _, key := range []string{"total", "enabled", "connected", "disconnected"} {
		if value, ok := summary[key].(float64); !ok || value != 0 {
			t.Errorf("summary.%s = %v, want 0", key, summary[key])
		}
	}
	if summary["multiWan"] != false || summary["runtimeAvailable"] != false {
		t.Errorf("summary flags = %+v, want false/false", summary)
	}
	for _, key := range []string{"defaultEgressInterfaces", "defaultEgressV6"} {
		if arr, ok := summary[key].([]any); !ok || len(arr) != 0 {
			t.Errorf("summary.%s = %v, want empty array", key, summary[key])
		}
	}
	if sessions, ok := payload["sessions"].([]any); !ok || len(sessions) != 0 {
		t.Errorf("sessions = %v, want empty array", payload["sessions"])
	}
	capabilities, ok := payload["capabilities"].(map[string]any)
	if !ok || capabilities["write"] != false || capabilities["sessionSettings"] != false || capabilities["loadBalancing"] != false {
		t.Errorf("demo capabilities = %v, want write=false sessionSettings=false loadBalancing=false", payload["capabilities"])
	}
	if reason, _ := capabilities["reason"].(string); strings.TrimSpace(reason) == "" {
		t.Errorf("capabilities.reason must explain read-only: %v", capabilities)
	}
	notices, ok := payload["notices"].([]any)
	if !ok || len(notices) == 0 {
		t.Errorf("demo notices must explain unmodeled WAN: %v", payload["notices"])
	}
	if !strings.Contains(string(body), "演示模式未对多 WAN / PPPoE 会话建模") {
		t.Errorf("demo notice text missing: %s", body)
	}
}

func TestWanHTTPJSONNeverLeaksSensitiveValues(t *testing.T) {
	live := wanLiveForTest(t, wanProductionConfigJSON, nil)
	module := &Module{router: live}
	recorder := httptest.NewRecorder()
	module.handleWan(recorder, httptest.NewRequest(http.MethodGet, "/api/wan", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("wan handler status = %d, body: %s", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	if !json.Valid([]byte(body)) {
		t.Fatalf("wan handler returned invalid JSON: %s", body)
	}
	for _, forbidden := range append(append([]string{}, wanForbiddenSecrets...), `"authentication"`, `"password":`, `"private-key"`, `"mystery-option"`, `"username":`, `"user":`) {
		if strings.Contains(body, forbidden) {
			t.Errorf("HTTP JSON leaked %q: %s", forbidden, body)
		}
	}

	var payload map[string]any
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatalf("decode wan response: %v", err)
	}
	allowedTop := map[string]bool{"mode": true, "generatedAt": true, "summary": true, "sessions": true, "capabilities": true, "loadBalancing": true, "versionProfile": true, "notices": true}
	for key := range payload {
		if !allowedTop[key] {
			t.Errorf("unexpected top-level key %q in WAN response", key)
		}
	}
	allowedSession := map[string]bool{
		"name": true, "kind": true, "description": true, "enabled": true, "sourceInterface": true,
		"hasUsername": true, "hasPasswordConfigured": true, "authRedacted": true, "defaultRoute": true,
		"mtu": true, "mru": true, "dialOnDemandSeconds": true, "holdoffSeconds": true, "defaultRouteDistance": true, "ipv6Enabled": true, "configuredIPv4": true,
		"configuredIPv6": true, "runtime": true, "defaultEgress": true, "health": true, "reasons": true,
	}
	allowedRuntime := map[string]bool{
		"available": true, "up": true, "operState": true, "carrier": true, "lowerUp": true, "addresses": true,
		"rxBytes": true, "txBytes": true, "rxErrors": true, "txErrors": true, "rxDrops": true, "txDrops": true,
		"rxBps": true, "txBps": true,
	}
	sessions, _ := payload["sessions"].([]any)
	if len(sessions) != 2 {
		t.Fatalf("sessions = %d, want 2", len(sessions))
	}
	for _, raw := range sessions {
		session, _ := raw.(map[string]any)
		for key := range session {
			if !allowedSession[key] {
				t.Errorf("unexpected session key %q", key)
			}
		}
		if session["authRedacted"] != true {
			t.Errorf("authRedacted must be true: %v", session["authRedacted"])
		}
		runtime, _ := session["runtime"].(map[string]any)
		for key := range runtime {
			if !allowedRuntime[key] {
				t.Errorf("unexpected runtime key %q", key)
			}
		}
	}
	for _, token := range []string{`"sessions":null`, `"notices":null`, `"defaultEgressInterfaces":null`, `"defaultEgressV6":null`, `"addresses":null`, `"reasons":null`, `"configuredIPv4":null`, `"configuredIPv6":null`} {
		if strings.Contains(body, token) {
			t.Errorf("response must keep arrays non-null: found %s", token)
		}
	}
	for _, secretKey := range []string{"authentication", "password", "username", "privateKey", "private-key", "pre-shared-key", "wireguard"} {
		if strings.Contains(strings.ToLower(body), `"`+strings.ToLower(secretKey)+`"`) {
			t.Errorf("response contains sensitive key %q: %s", secretKey, body)
		}
	}
}

func TestLiveWanWithoutFactsFallsBackToUnknown(t *testing.T) {
	live := wanLiveForTest(t, wanProductionConfigJSON, func(opts *LiveOptions) { opts.Facts = nil })
	data, err := live.Wan(context.Background())
	if err != nil {
		t.Fatalf("Wan: %v", err)
	}
	summary := data.Summary
	if summary.Total != 2 || summary.Enabled != 1 || summary.Connected != 0 || summary.Disconnected != 0 {
		t.Errorf("summary counts mismatch without facts: %+v", summary)
	}
	if summary.RuntimeAvailable || summary.MultiWan {
		t.Errorf("runtimeAvailable/multiWan = %v/%v, want false/false", summary.RuntimeAvailable, summary.MultiWan)
	}
	if summary.DefaultEgressInterfaces == nil || len(summary.DefaultEgressInterfaces) != 0 ||
		summary.DefaultEgressV6 == nil || len(summary.DefaultEgressV6) != 0 {
		t.Errorf("default egress arrays must be empty non-nil: %+v", summary)
	}

	p0 := wanSessionByName(t, data.Sessions, "pppoe0")
	if p0.Health != WanHealthUnknown || p0.DefaultEgress || len(p0.Reasons) == 0 {
		t.Errorf("enabled session without facts must be unknown with reasons: %+v", p0)
	}
	rt := p0.Runtime
	if rt.Available || rt.Up != nil || rt.OperState != nil || rt.Carrier != nil || rt.LowerUp != nil ||
		rt.RxBytes != nil || rt.TxBytes != nil || rt.RxErrors != nil || rt.TxErrors != nil ||
		rt.RxDrops != nil || rt.TxDrops != nil || rt.RxBps != nil || rt.TxBps != nil {
		t.Errorf("runtime fields must stay nil when facts are unavailable: %+v", rt)
	}
	if rt.Addresses == nil || len(rt.Addresses) != 0 {
		t.Errorf("runtime.addresses must be empty non-nil: %v", rt.Addresses)
	}
	p1 := wanSessionByName(t, data.Sessions, "pppoe1")
	if p1.Health != WanHealthDisabled {
		t.Errorf("disabled session health = %s, want disabled even without facts", p1.Health)
	}

	joined := strings.Join(data.Notices, "\n")
	for _, want := range []string{"hostfacts", "多 WAN 判定：false", "内核路由表不可用"} {
		if !strings.Contains(joined, want) {
			t.Errorf("fallback notices missing %q:\n%s", want, joined)
		}
	}
}

func TestWanHealthRules(t *testing.T) {
	linkLocalOnly := wanTestInterface("pppoe0", "up",
		wanTestAddress("fe80::1", "fe80::1/64", "link", 64),
		wanTestAddress("169.254.10.20", "169.254.10.20/16", "link", 16),
	)
	globalV6 := wanTestInterface("pppoe0", "up",
		wanTestAddress("240e:3b7:1234:5678::99", "240e:3b7:1234:5678::99/128", "global", 128),
	)
	globalV4 := wanTestInterface("pppoe0", "up",
		wanTestAddress("203.0.113.99", "203.0.113.99/32", "global", 32),
	)
	down := wanTestInterface("pppoe0", "down",
		wanTestAddress("203.0.113.99", "203.0.113.99/32", "global", 32),
	)
	unknownOper := wanTestInterface("pppoe0", "unknown",
		wanTestAddress("203.0.113.99", "203.0.113.99/32", "global", 32),
	)

	cases := []struct {
		name              string
		enabled           bool
		runtimeAvailable  bool
		infos             []InterfaceInfo
		wantHealth        string
		wantRuntimeAvail  bool
		wantUp            *bool
		wantDisconnected  int
		wantReasonContain string
	}{
		{name: "disabled", enabled: false, runtimeAvailable: true, infos: nil, wantHealth: WanHealthDisabled, wantRuntimeAvail: false, wantDisconnected: 0, wantReasonContain: "禁用"},
		{name: "runtime unavailable", enabled: true, runtimeAvailable: false, infos: nil, wantHealth: WanHealthUnknown, wantRuntimeAvail: false, wantDisconnected: 0, wantReasonContain: "hostfacts"},
		{name: "interface absent", enabled: true, runtimeAvailable: true, infos: nil, wantHealth: WanHealthUnknown, wantRuntimeAvail: false, wantDisconnected: 0, wantReasonContain: "未观测"},
		{name: "link up linklocal only", enabled: true, runtimeAvailable: true, infos: []InterfaceInfo{linkLocalOnly}, wantHealth: WanHealthDialingOrDown, wantRuntimeAvail: true, wantUp: changes.Ptr(true), wantDisconnected: 1, wantReasonContain: "全局"},
		{name: "link up global ipv6", enabled: true, runtimeAvailable: true, infos: []InterfaceInfo{globalV6}, wantHealth: WanHealthConnected, wantRuntimeAvail: true, wantUp: changes.Ptr(true), wantDisconnected: 0},
		{name: "link up global ipv4", enabled: true, runtimeAvailable: true, infos: []InterfaceInfo{globalV4}, wantHealth: WanHealthConnected, wantRuntimeAvail: true, wantUp: changes.Ptr(true), wantDisconnected: 0},
		{name: "link down", enabled: true, runtimeAvailable: true, infos: []InterfaceInfo{down}, wantHealth: WanHealthDisconnected, wantRuntimeAvail: true, wantUp: changes.Ptr(false), wantDisconnected: 1, wantReasonContain: "DOWN"},
		{name: "operstate unknown", enabled: true, runtimeAvailable: true, infos: []InterfaceInfo{unknownOper}, wantHealth: WanHealthDialingOrDown, wantRuntimeAvail: true, wantUp: nil, wantDisconnected: 1, wantReasonContain: "无法确认"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			session := wanTestSession("pppoe0", tc.enabled)
			data := buildWanData(changes.ModeLive, 0, []WanSession{session}, tc.infos, nil, false, tc.runtimeAvailable, nil)
			got := data.Sessions[0]
			if got.Health != tc.wantHealth {
				t.Errorf("health = %s, want %s; reasons=%v", got.Health, tc.wantHealth, got.Reasons)
			}
			if got.Runtime.Available != tc.wantRuntimeAvail {
				t.Errorf("runtime.available = %v, want %v", got.Runtime.Available, tc.wantRuntimeAvail)
			}
			if (got.Runtime.Up == nil) != (tc.wantUp == nil) || (got.Runtime.Up != nil && *got.Runtime.Up != *tc.wantUp) {
				t.Errorf("runtime.up = %v, want %v", got.Runtime.Up, tc.wantUp)
			}
			if data.Summary.Disconnected != tc.wantDisconnected {
				t.Errorf("summary.disconnected = %d, want %d", data.Summary.Disconnected, tc.wantDisconnected)
			}
			if tc.wantHealth == WanHealthConnected {
				if data.Summary.Connected != 1 {
					t.Errorf("summary.connected = %d, want 1", data.Summary.Connected)
				}
				if len(got.Reasons) != 0 {
					t.Errorf("connected session should have no reasons: %v", got.Reasons)
				}
			}
			if tc.wantReasonContain != "" {
				if !strings.Contains(strings.Join(got.Reasons, "(分隔)"), tc.wantReasonContain) {
					t.Errorf("reasons = %v, want substring %q", got.Reasons, tc.wantReasonContain)
				}
				if data.Summary.Connected != 0 {
					t.Errorf("summary.connected = %d, want 0", data.Summary.Connected)
				}
			}
			if got.Runtime.Addresses == nil {
				t.Errorf("runtime.addresses must never be nil")
			}
			if got.Reasons == nil {
				t.Errorf("reasons must never be nil")
			}
			if tc.name == "link up linklocal only" {
				if strings.Join(got.Runtime.Addresses, ",") != "fe80::1/64,169.254.10.20/16" {
					t.Errorf("link-local normalized addresses = %v", got.Runtime.Addresses)
				}
			}
		})
	}
}

func TestWanMultiDefaultRoutes(t *testing.T) {
	sessions := []WanSession{wanTestSession("pppoe0", true), wanTestSession("pppoe1", false)}
	multiRoutes := []KernelRoute{
		{Family: "ipv4", Default: true, Type: "unicast", Dev: "pppoe0"},
		{Family: "ipv4", Default: true, Type: "unicast", Dev: "pppoe1"},
		{Family: "ipv4", Default: false, Type: "unicast", Dev: "eth8"},
		{Family: "ipv4", Default: true, Type: "unreachable", Dev: "blackhole0"},
		{Family: "ipv6", Default: true, Type: "unicast", Nexthops: []KernelRouteNexthop{{Dev: "pppoe0"}, {Dev: "pppoe1"}}},
	}
	data := buildWanData(changes.ModeLive, 0, sessions, nil, multiRoutes, true, false, nil)
	if !data.Summary.MultiWan {
		t.Errorf("multiWan must be true when kernel has multiple default egress interfaces: %+v", data.Summary)
	}
	if strings.Join(data.Summary.DefaultEgressInterfaces, ",") != "pppoe0,pppoe1" {
		t.Errorf("defaultEgressInterfaces = %v", data.Summary.DefaultEgressInterfaces)
	}
	if strings.Join(data.Summary.DefaultEgressV6, ",") != "pppoe0,pppoe1" {
		t.Errorf("defaultEgressV6 = %v", data.Summary.DefaultEgressV6)
	}
	p0 := wanSessionByName(t, data.Sessions, "pppoe0")
	p1 := wanSessionByName(t, data.Sessions, "pppoe1")
	if !p0.DefaultEgress || !p1.DefaultEgress {
		t.Errorf("both sessions should be marked defaultEgress: pppoe0=%v pppoe1=%v", p0.DefaultEgress, p1.DefaultEgress)
	}
	notice := strings.Join(data.Notices, "\n")
	if !strings.Contains(notice, "多 WAN 判定：true") || !strings.Contains(notice, "启用 PPPoE 会话 1 个（<2）") || !strings.Contains(notice, "存在多个内核默认出口") {
		t.Errorf("multi-WAN explanation missing: %s", notice)
	}

	singleRoutes := []KernelRoute{
		{Family: "ipv4", Default: true, Type: "unicast", Dev: "pppoe0"},
		{Family: "ipv6", Default: true, Type: "unicast", Dev: "pppoe0"},
	}
	single := buildWanData(changes.ModeLive, 0, sessions, nil, singleRoutes, true, false, nil)
	if single.Summary.MultiWan {
		t.Errorf("multiWan must be false with one enabled PPPoE and one default egress per family: %+v", single.Summary)
	}
	singleP0 := wanSessionByName(t, single.Sessions, "pppoe0")
	singleP1 := wanSessionByName(t, single.Sessions, "pppoe1")
	if !singleP0.DefaultEgress || singleP1.DefaultEgress {
		t.Errorf("defaultEgress flags mismatch: pppoe0=%v pppoe1=%v", singleP0.DefaultEgress, singleP1.DefaultEgress)
	}
	if !strings.Contains(strings.Join(single.Notices, "\n"), "多 WAN 判定：false") {
		t.Errorf("false multi-WAN explanation missing: %v", single.Notices)
	}

	byConfig := buildWanData(changes.ModeLive, 0, []WanSession{wanTestSession("pppoe0", true), wanTestSession("pppoe1", true)}, nil, []KernelRoute{}, true, false, nil)
	if !byConfig.Summary.MultiWan {
		t.Errorf("multiWan must be true with >=2 enabled PPPoE sessions even without kernel defaults")
	}
	notice = strings.Join(byConfig.Notices, "\n")
	if !strings.Contains(notice, "启用 PPPoE 会话 2 个（≥2）") || !strings.Contains(notice, "内核默认出口 IPv4 []、IPv6 []") {
		t.Errorf("config multi-WAN explanation missing: %s", notice)
	}
	if byConfig.Summary.DefaultEgressInterfaces == nil || byConfig.Summary.DefaultEgressV6 == nil {
		t.Errorf("empty default egress arrays must be non-nil")
	}
}

type wanSequenceFacts struct {
	mu        sync.Mutex
	snapshots []hostfacts.Snapshot
	calls     int
}

func (f *wanSequenceFacts) Snapshot(ctx context.Context) hostfacts.Snapshot {
	f.mu.Lock()
	defer f.mu.Unlock()
	index := f.calls
	if index >= len(f.snapshots) {
		index = len(f.snapshots) - 1
	}
	f.calls++
	return f.snapshots[index]
}

func wanTestSnapshot(at time.Time, rxBytes, txBytes uint64) hostfacts.Snapshot {
	mtu := 1492
	prefixLen := 32
	lowerUp, up := true, true
	return hostfacts.Snapshot{
		CollectedAt: at,
		Interfaces: hostfacts.InterfaceFacts{
			SectionStatus: hostfacts.SectionStatus{Available: true},
			Items: []hostfacts.Interface{{
				Name: "pppoe0", AdminUp: true, OperState: "UNKNOWN", LowerUp: &lowerUp, Up: &up, MTU: &mtu,
				Addresses: []hostfacts.InterfaceAddress{{
					Family: "ipv4", Local: "203.0.113.7", CIDR: "203.0.113.7/32", PrefixLen: &prefixLen, Scope: "global", Dynamic: true,
				}},
				Stats: &hostfacts.InterfaceStats{RxBytes: rxBytes, TxBytes: txBytes, RxPackets: 100, TxPackets: 100},
			}},
		},
		Routes: hostfacts.RouteFacts{
			SectionStatus: hostfacts.SectionStatus{Available: true},
			Items: []hostfacts.Route{{
				Family: "ipv4", Table: "main", Destination: "default", Default: true, Type: "unicast", Protocol: "static", Origin: hostfacts.RouteOriginStatic, Dev: "pppoe0",
			}},
		},
	}
}

func TestWanRuntimeReusesObservedInterfaceRates(t *testing.T) {
	now := fixtureNow
	facts := &wanSequenceFacts{snapshots: []hostfacts.Snapshot{
		wanTestSnapshot(fixtureNow, 1000, 2000),
		wanTestSnapshot(fixtureNow.Add(3*time.Second), 4000, 8000),
	}}
	fake := newFakeVyos(t)
	fake.setConfig(decodeTestConfig(t, wanProductionConfigJSON))
	live := newTestLive(t, fake, LiveOptions{
		Facts: facts,
		Now:   func() time.Time { return now },
	})

	first, err := live.Wan(context.Background())
	if err != nil {
		t.Fatalf("first Wan: %v", err)
	}
	firstP0 := wanSessionByName(t, first.Sessions, "pppoe0")
	if firstP0.Health != WanHealthConnected || firstP0.Runtime.RxBps != nil || firstP0.Runtime.TxBps != nil {
		t.Errorf("first observation mismatch: health=%s rxBps=%v txBps=%v", firstP0.Health, firstP0.Runtime.RxBps, firstP0.Runtime.TxBps)
	}

	now = now.Add(3 * time.Second)
	second, err := live.Wan(context.Background())
	if err != nil {
		t.Fatalf("second Wan: %v", err)
	}
	secondP0 := wanSessionByName(t, second.Sessions, "pppoe0")
	if secondP0.Runtime.RxBps == nil || *secondP0.Runtime.RxBps != float64(1000) {
		t.Errorf("rxBps = %v, want 1000 (3000 bytes / 3s)", secondP0.Runtime.RxBps)
	}
	if secondP0.Runtime.TxBps == nil || *secondP0.Runtime.TxBps != float64(2000) {
		t.Errorf("txBps = %v, want 2000 (6000 bytes / 3s)", secondP0.Runtime.TxBps)
	}
	if secondP0.Runtime.RxBytes == nil || *secondP0.Runtime.RxBytes != float64(4000) {
		t.Errorf("rxBytes = %v, want 4000", secondP0.Runtime.RxBytes)
	}
	if !second.Summary.RuntimeAvailable || second.Summary.MultiWan {
		t.Errorf("second summary flags mismatch: %+v", second.Summary)
	}
}
