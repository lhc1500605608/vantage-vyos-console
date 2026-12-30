package router

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDetectWanVersionProfileCalendarRollingAndLegacy(t *testing.T) {
	rollingConfig := decodeTestConfig(t, `{"interfaces":{"pppoe":{"pppoe0":{"source-interface":"eth0","no-default-route":{},"connect-on-demand":{},"idle-timeout":"60","holdoff":"20","mtu":"1492","authentication":{"username":"private-rolling-user","password":"private-rolling-pass"}}}},"load-balancing":{"wan":{"rule":{"1":{}}}}}`)
	profile := detectWanVersionProfile("VyOS 2026.11\n", rollingConfig)
	if profile.ObservedVersion != "VyOS 2026.11" || profile.VersionSource != "vyos_info" || profile.Era != "calendar_2026_11_plus" || profile.ExpectedDialect != "rolling" {
		t.Fatalf("calendar version profile mismatch: %+v", profile)
	}
	if profile.ConfigDialect != "rolling" || profile.DialectConflict || !profile.LoadBalancingObserved || len(profile.Warnings) != 0 {
		t.Fatalf("calendar config evidence mismatch: %+v", profile)
	}
	raw, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"private-rolling-user", "private-rolling-pass"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("version profile leaked credential value %q", secret)
		}
	}

	cases := []struct {
		version, config, era, expected, dialect, source string
	}{
		{"2026.11", `{}`, "calendar_2026_11_plus", "rolling", "not_configured", "vyos_info"},
		{"2026.11-scutum", `{}`, "calendar_2026_11_plus", "rolling", "not_configured", "vyos_info"},
		{"1.4-rolling-202506010000", `{}`, "rolling_1x", "rolling", "not_configured", "vyos_info"},
		{"VyOS 1.4-rolling-202506010000", `{}`, "rolling_1x", "rolling", "not_configured", "vyos_info"},
		{"VyOS 1.3.8", `{"interfaces":{"pppoe":{"pppoe0":{"default-route":"auto","dial-on-demand":"30","authentication":{"user":"private-old-user","password":"private-old-pass"}}}}}`, "legacy_1x", "legacy", "legacy", "vyos_info"},
		{"", `{"interfaces":{"pppoe":{"pppoe0":{"connect-on-demand":{},"mtu":"1492"}}}}`, "unknown", "unknown", "rolling", "config_only"},
	}
	for _, tc := range cases {
		got := detectWanVersionProfile(tc.version, decodeTestConfig(t, tc.config))
		if got.Era != tc.era || got.ExpectedDialect != tc.expected || got.ConfigDialect != tc.dialect || got.VersionSource != tc.source {
			t.Errorf("version=%q profile=%+v, want era=%s expected=%s dialect=%s source=%s", tc.version, got, tc.era, tc.expected, tc.dialect, tc.source)
		}
		if strings.Contains(mustJSON(t, got), "private-old-") {
			t.Errorf("legacy profile leaked credentials: %+v", got)
		}
	}
}

func TestDetectWanVersionProfileConflictsAndUnknowns(t *testing.T) {
	legacyAgainstCalendar := decodeTestConfig(t, `{"interfaces":{"pppoe":{"pppoe0":{"default-route":"auto","dial-on-demand":"60"}}}}`)
	conflict := detectWanVersionProfile("VyOS 2026.11.scutum", legacyAgainstCalendar)
	if !conflict.DialectConflict || conflict.ExpectedDialect != "rolling" || conflict.ConfigDialect != "legacy" || len(conflict.Warnings) == 0 {
		t.Fatalf("expected advisory conflict for calendar version with legacy fields: %+v", conflict)
	}

	unmarked := decodeTestConfig(t, `{"interfaces":{"pppoe":{"pppoe0":{"mtu":"1492","nexthop-route":{}},"pppoe1":{"source-interface":"eth1"}}}}`)
	gotUnmarked := detectWanVersionProfile("unrecognized build", unmarked)
	if gotUnmarked.ConfigDialect != "unknown" || gotUnmarked.ExpectedDialect != "unknown" || gotUnmarked.DialectConflict || len(gotUnmarked.Warnings) == 0 {
		t.Fatalf("unmarked sessions should not assert a dialect: %+v", gotUnmarked)
	}
	gotMixed := detectWanVersionProfile("VyOS 2026.11 custom", decodeTestConfig(t, `{"interfaces":{"pppoe":{"pppoe0":{"connect-on-demand":{},"default-route":"auto"}}}}`))
	if gotMixed.ConfigDialect != "mixed" || gotMixed.ExpectedDialect != "rolling" || !gotMixed.DialectConflict || len(gotMixed.Warnings) == 0 {
		t.Fatalf("mixed dialect evidence not detected: %+v", gotMixed)
	}

	empty := detectWanVersionProfile("", decodeTestConfig(t, `{}`))
	if empty.VersionSource != "unavailable" || empty.ConfigDialect != "not_configured" || empty.Era != "unknown" || len(empty.Warnings) == 0 {
		t.Fatalf("empty evidence mismatch: %+v", empty)
	}

	weird := detectWanVersionProfile("VyOS 2026.11\r\nignored\x00text "+strings.Repeat("x", 160), decodeTestConfig(t, `{}`))
	if strings.ContainsAny(weird.ObservedVersion, "\r\n\x00") || len([]rune(weird.ObservedVersion)) > 97 {
		t.Fatalf("observed version not safely bounded: %q", weird.ObservedVersion)
	}
}

func TestLiveWanAttachesObservedVersionEvidenceWithoutSecrets(t *testing.T) {
	config := `{"interfaces":{"pppoe":{"pppoe0":{"source-interface":"eth0","no-default-route":{},"connect-on-demand":{},"holdout":"ignored","authentication":{"username":"live-private-user","password":"live-private-pass"}}}},"load-balancing":{"wan":{"rule":{"1":{"inbound-interface":"eth0","interface":{"pppoe0":{}}}}}}}`
	svc := wanLiveForTest(t, config, nil)
	data, err := svc.Wan(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	profile := data.VersionProfile
	if profile.VersionSource != "vyos_info" || profile.ExpectedDialect != "rolling" || profile.Era != "rolling_1x" || profile.ConfigDialect != "rolling" || profile.DialectConflict || !profile.LoadBalancingObserved {
		t.Fatalf("live WAN version evidence mismatch: %+v", profile)
	}
	if strings.Contains(mustJSON(t, data), "live-private-") {
		t.Fatalf("live WAN response leaked credentials through version evidence")
	}
	if !data.Capabilities.SessionSettings || data.Capabilities.SessionCreate || !data.Capabilities.SessionDelete || data.Capabilities.Credentials || data.Capabilities.LoadBalancing {
		t.Fatalf("version evidence must not expand the narrow guarded write slice: %+v", data.Capabilities)
	}
}

func TestProductionFixtureVersionEvidence(t *testing.T) {
	profile := detectWanVersionProfile("VyOS 2026.11", decodeTestConfig(t, wanProductionConfigJSON))
	if profile.Era != "calendar_2026_11_plus" || profile.ExpectedDialect != "rolling" || profile.ConfigDialect != "legacy" || !profile.DialectConflict || len(profile.Warnings) == 0 {
		t.Fatalf("legacy-shaped fixture on calendar version should surface an advisory conflict: %+v", profile)
	}
	if profile.VersionSource != "vyos_info" {
		t.Fatalf("production fixture should carry observed version evidence: %+v", profile)
	}
}
