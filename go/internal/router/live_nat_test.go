package router

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"vantage/internal/changes"
)

// sourceNatFixtureJSON covers the production shape of `nat source rule`:
// several masquerade rules (including one disabled and one before the first
// enabled masquerade), an outbound-interface group, source/destination groups,
// an address translation with a port range, a disabled rule with complex
// attributes the model cannot represent, a hairpin-style rule, an unknown
// outbound-interface key, an empty rule node and a non-numeric key.
const sourceNatFixtureJSON = `{
  "system": {"host-name": "nat-edge", "time-zone": "Asia/Shanghai"},
  "interfaces": {"ethernet": {"eth0": {"description": "WAN"}}},
  "nat": {
    "source": {"rule": {
      "90": {"description": "旧默认出口（禁用）", "disable": {}, "outbound-interface": {"name": "pppoe0"}, "translation": {"address": "masquerade"}, "source": {"address": ["10.90.0.0/16"]}},
      "100": {"description": "内网默认出口（电信）", "log": {}, "outbound-interface": {"name": "pppoe1"}, "translation": {"address": "masquerade"}, "source": {"address": ["10.233.0.0/16"]}},
      "110": {"description": "联通备用出口", "outbound-interface": {"name": "pppoe0"}, "translation": {"address": "masquerade"}, "protocol": "tcp", "source": {"group": {"network-group": ["LAN_NETS", "OFFICE_NETS"]}}, "destination": {"port": "443"}},
      "120": {"description": "备份专线 SNAT 地址", "outbound-interface": {"name": "pppoe1"}, "translation": {"address": "198.51.100.50", "port": "1024-65535"}, "protocol": "tcp_udp", "source": {"address": ["10.233.1.0/24"], "port": ["1024-65535", "2000"]}},
      "130": {"description": "NAT 地址池（禁用）", "disable": {}, "outbound-interface": {"group": "WAN_IFS"}, "translation": {"address": ["203.0.113.10", "203.0.113.11"], "options": {"address-group": "SNAT_POOL"}}, "source": {"address": ["10.233.2.0/24"]}, "protocol": "tcp", "load-balance": {"hash-fields": {"src-ip": {}}}},
      "140": {"description": "回程 Hairpin", "outbound-interface": {"name": "pppoe0"}, "inbound-interface": {"name": "br0"}, "source": {"address": ["10.233.3.0/24"]}, "destination": {"address": ["198.51.100.80/32"], "port": ["80", "443"], "group": {"port-group": "WEB_PORTS"}, "exclude": {}}, "translation": {"address": "198.51.100.80"}},
      "150": {"description": "未知出站键", "outbound-interface": {"interface": "pppoe0"}, "source": {"address": "10.233.4.0/24"}, "translation": {"address": "masquerade"}},
      "160": {},
      "abc": {"description": "非数字规则", "translation": {"address": "masquerade"}}
    }}
  }
}`

func sourceNatFixture(t *testing.T) configMap {
	t.Helper()
	return decodeTestConfig(t, sourceNatFixtureJSON)
}

func unsupportedContains(rule changes.SourceNatRule, code string) bool {
	return sliceHasString(rule.Unsupported, code)
}

func TestParseSourceNatRulesCompleteReadOnlyModel(t *testing.T) {
	rules := parseSourceNatRules(sourceNatFixture(t))
	if len(rules) != 7 {
		ids := make([]int, 0, len(rules))
		for _, rule := range rules {
			ids = append(ids, rule.ID)
		}
		t.Fatalf("source rules = %d (%v), want 7 numeric non-empty rules", len(rules), ids)
	}
	wantIDs := []int{90, 100, 110, 120, 130, 140, 150}
	for i, rule := range rules {
		if rule.ID != wantIDs[i] {
			t.Fatalf("rule order = %d at %d, want %d", rule.ID, i, wantIDs[i])
		}
		if !rule.ReadOnly || rule.ReadOnlyReason == nil || *rule.ReadOnlyReason != changes.SourceNatReadOnlyReason {
			t.Errorf("rule %d must be read-only with a reason: %+v", rule.ID, rule)
		}
		// Every slice must be non-nil, even when empty.
		if rule.SourceAddresses == nil || rule.SourcePorts == nil || rule.SourceGroups == nil ||
			rule.DestinationAddresses == nil || rule.DestinationPorts == nil || rule.DestinationGroups == nil ||
			rule.Unsupported == nil {
			t.Errorf("rule %d has a nil slice: %+v", rule.ID, rule)
		}
	}
	byID := map[int]changes.SourceNatRule{}
	for _, rule := range rules {
		byID[rule.ID] = rule
	}

	// Disabled rule before the first enabled masquerade: still listed.
	disabled := byID[90]
	if disabled.Enabled || disabled.Description != "旧默认出口（禁用）" || disabled.TranslationAddress == nil || *disabled.TranslationAddress != "masquerade" {
		t.Errorf("disabled rule 90 mismatch: %+v", disabled)
	}
	if disabled.OutboundInterface == nil || *disabled.OutboundInterface != "pppoe0" || disabled.OutboundInterfaceKind != "name" {
		t.Errorf("rule 90 outbound mismatch: %+v", disabled)
	}
	if len(disabled.SourceAddresses) != 1 || disabled.SourceAddresses[0] != "10.90.0.0/16" {
		t.Errorf("rule 90 source mismatch: %+v", disabled)
	}

	// Production-like masquerade rule.
	primary := byID[100]
	if !primary.Enabled || !primary.Log || primary.Description != "内网默认出口（电信）" {
		t.Errorf("rule 100 mismatch: %+v", primary)
	}
	if primary.OutboundInterface == nil || *primary.OutboundInterface != "pppoe1" || primary.OutboundInterfaceKind != "name" {
		t.Errorf("rule 100 outbound mismatch: %+v", primary)
	}
	if primary.TranslationAddress == nil || *primary.TranslationAddress != "masquerade" || primary.TranslationPort != nil || primary.Protocol != nil {
		t.Errorf("rule 100 translation mismatch: %+v", primary)
	}
	if len(primary.SourceAddresses) != 1 || primary.SourceAddresses[0] != "10.233.0.0/16" || len(primary.Unsupported) != 0 {
		t.Errorf("rule 100 source/unsupported mismatch: %+v", primary)
	}

	// Source network groups + destination port + protocol.
	backup := byID[110]
	if !backup.Enabled || backup.OutboundInterface == nil || *backup.OutboundInterface != "pppoe0" {
		t.Errorf("rule 110 mismatch: %+v", backup)
	}
	if len(backup.SourceGroups) != 2 ||
		backup.SourceGroups[0] != (changes.SourceNatGroupRef{Kind: "network-group", Name: "LAN_NETS"}) ||
		backup.SourceGroups[1] != (changes.SourceNatGroupRef{Kind: "network-group", Name: "OFFICE_NETS"}) {
		t.Errorf("rule 110 source groups mismatch: %+v", backup.SourceGroups)
	}
	if backup.Protocol == nil || *backup.Protocol != "tcp" || len(backup.DestinationPorts) != 1 || backup.DestinationPorts[0] != "443" || len(backup.DestinationAddresses) != 0 {
		t.Errorf("rule 110 conditions mismatch: %+v", backup)
	}
	if backup.TranslationAddress == nil || *backup.TranslationAddress != "masquerade" || len(backup.Unsupported) != 0 {
		t.Errorf("rule 110 translation/unsupported mismatch: %+v", backup)
	}

	// Address translation (not masquerade) with a port range and source ports.
	addressRule := byID[120]
	if !addressRule.Enabled || addressRule.TranslationAddress == nil || *addressRule.TranslationAddress != "198.51.100.50" {
		t.Errorf("rule 120 translation mismatch: %+v", addressRule)
	}
	if addressRule.TranslationPort == nil || *addressRule.TranslationPort != "1024-65535" {
		t.Errorf("rule 120 translation port mismatch: %+v", addressRule)
	}
	if addressRule.Protocol == nil || *addressRule.Protocol != "tcp_udp" {
		t.Errorf("rule 120 protocol mismatch: %+v", addressRule)
	}
	if len(addressRule.SourceAddresses) != 1 || addressRule.SourceAddresses[0] != "10.233.1.0/24" {
		t.Errorf("rule 120 source addresses mismatch: %+v", addressRule)
	}
	if strings.Join(addressRule.SourcePorts, ",") != "1024-65535,2000" {
		t.Errorf("rule 120 source ports mismatch: %+v", addressRule.SourcePorts)
	}
	if len(addressRule.Unsupported) != 0 {
		t.Errorf("rule 120 should be fully representable: %v", addressRule.Unsupported)
	}

	// Disabled complex rule: outbound group, address pool (multiple addresses),
	// translation options and load-balance. Nothing may be hidden and the
	// unsupported codes must not echo configuration values.
	complexRule := byID[130]
	if complexRule.Enabled || complexRule.Description != "NAT 地址池（禁用）" {
		t.Errorf("rule 130 enabled/description mismatch: %+v", complexRule)
	}
	if complexRule.OutboundInterface == nil || *complexRule.OutboundInterface != "WAN_IFS" || complexRule.OutboundInterfaceKind != "group" {
		t.Errorf("rule 130 outbound group mismatch: %+v", complexRule)
	}
	if complexRule.TranslationAddress != nil || complexRule.TranslationPort != nil {
		t.Errorf("address pool must not be claimed as a single translation value: %+v", complexRule)
	}
	for _, code := range []string{"load-balance", "translation.address:complex", "translation.options"} {
		if !unsupportedContains(complexRule, code) {
			t.Errorf("rule 130 unsupported missing %q: %v", code, complexRule.Unsupported)
		}
	}
	for _, code := range complexRule.Unsupported {
		for _, forbidden := range []string{"203.0.113", "SNAT_POOL", "hash-fields", "src-ip", "WAN_IFS", "198.51.100"} {
			if strings.Contains(code, forbidden) {
				t.Errorf("unsupported code %q leaked a configuration value (%q)", code, forbidden)
			}
		}
	}

	// Hairpin-style rule: inbound-interface, destination group/port/address.
	hairpin := byID[140]
	if hairpin.OutboundInterface == nil || *hairpin.OutboundInterface != "pppoe0" || hairpin.OutboundInterfaceKind != "name" {
		t.Errorf("rule 140 outbound mismatch: %+v", hairpin)
	}
	if hairpin.InboundInterface == nil || *hairpin.InboundInterface != "br0" || hairpin.InboundInterfaceKind != "name" {
		t.Errorf("rule 140 inbound mismatch: %+v", hairpin)
	}
	if len(hairpin.DestinationAddresses) != 1 || hairpin.DestinationAddresses[0] != "198.51.100.80/32" {
		t.Errorf("rule 140 destination addresses mismatch: %+v", hairpin)
	}
	if strings.Join(hairpin.DestinationPorts, ",") != "80,443" {
		t.Errorf("rule 140 destination ports mismatch: %+v", hairpin.DestinationPorts)
	}
	if len(hairpin.DestinationGroups) != 1 || hairpin.DestinationGroups[0] != (changes.SourceNatGroupRef{Kind: "port-group", Name: "WEB_PORTS"}) {
		t.Errorf("rule 140 destination groups mismatch: %+v", hairpin.DestinationGroups)
	}
	if hairpin.TranslationAddress == nil || *hairpin.TranslationAddress != "198.51.100.80" || !unsupportedContains(hairpin, "destination.exclude") {
		t.Errorf("rule 140 translation/unsupported mismatch: %+v", hairpin)
	}

	// Unknown outbound-interface shape: rule still listed, interface unknown.
	unknown := byID[150]
	if !unknown.Enabled || unknown.OutboundInterface != nil || unknown.OutboundInterfaceKind != "" {
		t.Errorf("rule 150 outbound must stay unknown: %+v", unknown)
	}
	if !unsupportedContains(unknown, "outbound-interface.interface") {
		t.Errorf("rule 150 unsupported missing outbound-interface.interface: %v", unknown.Unsupported)
	}
	if unknown.TranslationAddress == nil || *unknown.TranslationAddress != "masquerade" {
		t.Errorf("rule 150 translation mismatch: %+v", unknown)
	}

	// Legacy masquerade summary keeps the first ENABLED masquerade rule.
	_, legacy := parseNat(sourceNatFixture(t))
	if !legacy.Enabled || legacy.InterfaceName == nil || *legacy.InterfaceName != "pppoe1" {
		t.Errorf("legacy masquerade must stay the first enabled masquerade (rule 100/pppoe1): %+v", legacy)
	}
}

func TestParseSourceNatRulesLegacyFixtureAndEmpty(t *testing.T) {
	// Existing single-rule fixture still parses as one read-only source rule.
	rules := parseSourceNatRules(decodeLiveConfig(t, ""))
	if len(rules) != 1 {
		t.Fatalf("legacy fixture source rules = %d, want 1", len(rules))
	}
	rule := rules[0]
	if rule.ID != 100 || rule.Description != "源 NAT 规则 #100" || !rule.Enabled || rule.ReadOnly != true {
		t.Errorf("legacy source rule mismatch: %+v", rule)
	}
	if rule.OutboundInterface == nil || *rule.OutboundInterface != "eth0" || rule.OutboundInterfaceKind != "name" || rule.TranslationAddress == nil || *rule.TranslationAddress != "masquerade" {
		t.Errorf("legacy source rule fields mismatch: %+v", rule)
	}
	if rule.Unsupported == nil || len(rule.Unsupported) != 0 {
		t.Errorf("legacy source rule unsupported = %v", rule.Unsupported)
	}

	// Empty configuration yields an empty, non-nil slice and a zero summary
	// whose arrays are still non-nil.
	empty := parseSourceNatRules(configMap{})
	if empty == nil || len(empty) != 0 {
		t.Fatalf("empty source rules = %#v", empty)
	}
	summary := summarizeSourceNat(empty)
	if summary.Total != 0 || summary.Enabled != 0 || summary.Disabled != 0 || summary.Masquerade != 0 || summary.WithUnsupported != 0 {
		t.Errorf("empty summary counts = %+v", summary)
	}
	if summary.EnabledOutboundInterfaces == nil || summary.EnabledOutboundGroups == nil || summary.Rules == nil {
		t.Errorf("summary arrays must not be nil: %+v", summary)
	}
}

func TestSourceNatSummaryMultiWAN(t *testing.T) {
	summary := summarizeSourceNat(parseSourceNatRules(sourceNatFixture(t)))
	if summary.Total != 7 || summary.Enabled != 5 || summary.Disabled != 2 {
		t.Errorf("summary counts (total/enabled/disabled) = %d/%d/%d, want 7/5/2", summary.Total, summary.Enabled, summary.Disabled)
	}
	if summary.Masquerade != 4 {
		t.Errorf("masquerade rule count = %d, want 4 (rules 90,100,110,150)", summary.Masquerade)
	}
	if summary.WithUnsupported != 3 {
		t.Errorf("withUnsupported = %d, want 3 (rules 130,140,150)", summary.WithUnsupported)
	}
	if strings.Join(summary.EnabledOutboundInterfaces, ",") != "pppoe1,pppoe0" {
		t.Errorf("enabled outbound interfaces = %v, want [pppoe1 pppoe0] in rule order", summary.EnabledOutboundInterfaces)
	}
	if summary.EnabledOutboundGroups == nil || len(summary.EnabledOutboundGroups) != 0 {
		t.Errorf("enabled outbound groups = %v, want [] (the only group rule is disabled)", summary.EnabledOutboundGroups)
	}
	if len(summary.Rules) != 7 {
		t.Fatalf("brief rules = %d, want 7", len(summary.Rules))
	}
	byID := map[int]SourceNatRuleBrief{}
	for _, brief := range summary.Rules {
		byID[brief.ID] = brief
	}
	if b := byID[100]; !b.Enabled || !b.Masquerade || b.OutboundInterface == nil || *b.OutboundInterface != "pppoe1" || b.TranslationAddress == nil || *b.TranslationAddress != "masquerade" || b.UnsupportedCount != 0 || !b.ReadOnly {
		t.Errorf("brief 100 mismatch: %+v", b)
	}
	if b := byID[120]; !b.Enabled || b.Masquerade || b.TranslationAddress == nil || *b.TranslationAddress != "198.51.100.50" || b.UnsupportedCount != 0 {
		t.Errorf("brief 120 mismatch: %+v", b)
	}
	if b := byID[130]; b.Enabled || b.Masquerade || b.OutboundInterface == nil || *b.OutboundInterface != "WAN_IFS" || b.OutboundInterfaceKind != "group" || b.UnsupportedCount != 3 {
		t.Errorf("brief 130 mismatch: %+v", b)
	}
	if b := byID[150]; !b.Enabled || !b.Masquerade || b.OutboundInterface != nil || b.UnsupportedCount != 1 {
		t.Errorf("brief 150 mismatch: %+v", b)
	}

	// Enabled outbound group rules appear in the group list, not the interface list.
	groupRules := []changes.SourceNatRule{
		{ID: 10, Enabled: true, OutboundInterface: changes.Ptr("WAN_IFS"), OutboundInterfaceKind: "group", TranslationAddress: changes.Ptr("masquerade"), ReadOnly: true},
		{ID: 20, Enabled: true, OutboundInterface: changes.Ptr("pppoe0"), OutboundInterfaceKind: "name", TranslationAddress: changes.Ptr("masquerade"), ReadOnly: true},
		{ID: 30, Enabled: true, OutboundInterface: changes.Ptr("pppoe0"), OutboundInterfaceKind: "name", TranslationAddress: changes.Ptr("masquerade"), ReadOnly: true},
	}
	groupSummary := summarizeSourceNat(groupRules)
	if strings.Join(groupSummary.EnabledOutboundGroups, ",") != "WAN_IFS" || strings.Join(groupSummary.EnabledOutboundInterfaces, ",") != "pppoe0" {
		t.Errorf("group summary outbound lists mismatch: %+v", groupSummary)
	}
}

func TestLiveNatSourceObservationJSONAndNoSourceWrites(t *testing.T) {
	fake := newFakeVyos(t)
	fake.setConfig(sourceNatFixture(t))
	live := newTestLive(t, fake, LiveOptions{})
	ctx := context.Background()

	nat, err := live.Nat(ctx)
	if err != nil {
		t.Fatalf("nat: %v", err)
	}
	if nat.Mode != changes.ModeLive || len(nat.Rules) != 0 || len(nat.SourceRules) != 7 {
		t.Fatalf("live nat shape mismatch: rules=%d sourceRules=%d", len(nat.Rules), len(nat.SourceRules))
	}
	if !nat.SourceReadOnly {
		t.Errorf("live sourceReadOnly must be true")
	}
	if !nat.Masquerade.Enabled || nat.Masquerade.InterfaceName == nil || *nat.Masquerade.InterfaceName != "pppoe1" {
		t.Errorf("legacy masquerade mismatch: %+v", nat.Masquerade)
	}
	if !strings.Contains(nat.SourceNotice, "只读") || !strings.Contains(nat.SourceNotice, "source NAT") {
		t.Errorf("sourceNotice should explain read-only source NAT: %q", nat.SourceNotice)
	}
	if nat.SourceSummary.Total != 7 || strings.Join(nat.SourceSummary.EnabledOutboundInterfaces, ",") != "pppoe1,pppoe0" {
		t.Errorf("sourceSummary mismatch: %+v", nat.SourceSummary)
	}
	if nat.Notices != nil {
		t.Errorf("legacy notices must stay untouched: %v", nat.Notices)
	}

	// Generating a destination NAT rule never touches source NAT: every write
	// operation stays under nat destination and nothing is configured by a read.
	prepared, err := live.PrepareChange(ctx, json.RawMessage(`{"type":"nat.rule.add","payload":{"description":"新映射","protocol":"tcp","inboundInterface":"eth0","externalPort":9443,"internalAddress":"10.10.10.20","internalPort":443}}`))
	if err != nil {
		t.Fatalf("prepare nat.rule.add: %v", err)
	}
	if len(prepared.Operations) == 0 {
		t.Fatalf("expected destination NAT operations")
	}
	for _, op := range prepared.Operations {
		joined := strings.Join(op.Path, " ")
		if !strings.HasPrefix(joined, "nat destination rule ") {
			t.Errorf("source NAT writes must never be generated, got path %q", joined)
		}
		if strings.Contains(joined, "nat source") {
			t.Errorf("unexpected source NAT operation: %q", joined)
		}
	}
	if strings.Contains(prepared.Diff, "nat source") {
		t.Errorf("diff must not contain source NAT operations:\n%s", prepared.Diff)
	}
	if !strings.Contains(prepared.Diff, "nat destination") {
		t.Errorf("diff should contain destination NAT operations:\n%s", prepared.Diff)
	}
	fake.mu.Lock()
	if len(fake.configureCalls) != 0 {
		t.Errorf("reads/prepare must not configure the router")
	}
	fake.mu.Unlock()

	// Serving the live NAT payload over HTTP keeps legacy keys and adds the
	// read-only source fields with stable names and non-null arrays.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := live.Nat(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(data)
	}))
	defer server.Close()
	resp, err := http.Get(server.URL + "/api/nat")
	if err != nil {
		t.Fatalf("GET nat: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET nat status %d: %s", resp.StatusCode, body)
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.UseNumber()
	var payload map[string]any
	if err := dec.Decode(&payload); err != nil {
		t.Fatalf("decode nat JSON: %v", err)
	}
	for _, key := range []string{"mode", "rules", "masquerade", "sourceRules", "sourceReadOnly", "sourceSummary", "sourceNotice", "notices"} {
		if key == "notices" {
			if _, ok := payload[key]; ok {
				t.Errorf("empty legacy notices should stay omitted")
			}
			continue
		}
		if _, ok := payload[key]; !ok {
			t.Errorf("nat JSON missing %q", key)
		}
	}
	if payload["sourceReadOnly"] != true || payload["mode"] != "live" {
		t.Errorf("nat JSON flags mismatch: %+v", payload)
	}
	sourceRules := payload["sourceRules"].([]any)
	if len(sourceRules) != 7 {
		t.Fatalf("sourceRules JSON len = %d", len(sourceRules))
	}
	first := sourceRules[0].(map[string]any)
	for _, key := range []string{"id", "description", "enabled", "log", "outboundInterface", "outboundInterfaceKind", "inboundInterface", "inboundInterfaceKind", "sourceAddresses", "sourcePorts", "sourceGroups", "destinationAddresses", "destinationPorts", "destinationGroups", "protocol", "translationAddress", "translationPort", "readOnly", "readOnlyReason", "unsupported"} {
		if _, ok := first[key]; !ok {
			t.Errorf("source rule JSON missing %q", key)
		}
	}
	if first["readOnly"] != true || first["translationAddress"] != "masquerade" || first["outboundInterface"] != "pppoe0" || first["enabled"] != false {
		t.Errorf("first source rule JSON mismatch: %+v", first)
	}
	for _, key := range []string{"sourceAddresses", "sourcePorts", "sourceGroups", "destinationAddresses", "destinationPorts", "destinationGroups", "unsupported"} {
		if first[key] == nil {
			t.Errorf("source rule %s must be an array, not null", key)
		}
		if _, ok := first[key].([]any); !ok {
			t.Errorf("source rule %s must be an array, got %T", key, first[key])
		}
	}
	if first["inboundInterface"] != nil || first["protocol"] != nil || first["translationPort"] != nil || first["outboundInterfaceKind"] != "name" {
		t.Errorf("nullable source rule fields mismatch: %+v", first)
	}
	complex := sourceRules[4].(map[string]any)
	if complex["id"] != json.Number("130") || complex["translationAddress"] != nil || complex["unsupported"] == nil {
		t.Errorf("complex rule JSON mismatch: %+v", complex)
	}
	summary := payload["sourceSummary"].(map[string]any)
	for _, key := range []string{"total", "enabled", "disabled", "masquerade", "withUnsupported", "enabledOutboundInterfaces", "enabledOutboundGroups", "rules"} {
		if _, ok := summary[key]; !ok {
			t.Errorf("sourceSummary JSON missing %q", key)
		}
	}
	if summary["total"] != json.Number("7") || summary["enabled"] != json.Number("5") || summary["disabled"] != json.Number("2") || summary["masquerade"] != json.Number("4") || summary["withUnsupported"] != json.Number("3") {
		t.Errorf("sourceSummary counts JSON mismatch: %+v", summary)
	}
	if len(summary["enabledOutboundInterfaces"].([]any)) != 2 || summary["enabledOutboundGroups"] == nil || len(summary["rules"].([]any)) != 7 {
		t.Errorf("sourceSummary arrays JSON mismatch: %+v", summary)
	}
	brief := summary["rules"].([]any)[1].(map[string]any)
	for _, key := range []string{"id", "description", "enabled", "outboundInterface", "outboundInterfaceKind", "translationAddress", "masquerade", "readOnly", "unsupportedCount"} {
		if _, ok := brief[key]; !ok {
			t.Errorf("sourceSummary brief missing %q", key)
		}
	}

	// No source rules: explicit empty array, read-only flag and a notice; the
	// summary is a zero object with empty arrays.
	emptyFake := newFakeVyos(t)
	emptyFake.setConfig(configMap{"system": map[string]any{"host-name": "empty"}})
	emptyLive := newTestLive(t, emptyFake, LiveOptions{})
	emptyNat, err := emptyLive.Nat(ctx)
	if err != nil {
		t.Fatalf("empty nat: %v", err)
	}
	if emptyNat.SourceRules == nil || len(emptyNat.SourceRules) != 0 || !emptyNat.SourceReadOnly || !strings.Contains(emptyNat.SourceNotice, "未发现") {
		t.Errorf("empty source rules mismatch: %+v", emptyNat)
	}
	if emptyNat.SourceSummary.Total != 0 || emptyNat.SourceSummary.Rules == nil || emptyNat.SourceSummary.EnabledOutboundInterfaces == nil || emptyNat.SourceSummary.EnabledOutboundGroups == nil {
		t.Errorf("empty source summary mismatch: %+v", emptyNat.SourceSummary)
	}
	if emptyNat.Masquerade.Enabled {
		t.Errorf("empty config must not report masquerade")
	}
}

func TestDemoNatSourceFieldsCompatible(t *testing.T) {
	env := newTestEnv(t, 90)
	nat, err := env.demo.Nat(context.Background())
	if err != nil {
		t.Fatalf("demo nat: %v", err)
	}
	// Legacy demo fields stay intact.
	if len(nat.Rules) != 3 || !nat.Masquerade.Enabled || nat.Masquerade.InterfaceName == nil || *nat.Masquerade.InterfaceName != "eth0" {
		t.Errorf("demo legacy nat fields changed: rules=%d masquerade=%+v", len(nat.Rules), nat.Masquerade)
	}
	// New fields are empty/read-write-compatible for demo data.
	if nat.SourceRules == nil || len(nat.SourceRules) != 0 || nat.SourceReadOnly || nat.SourceNotice != "" {
		t.Errorf("demo source fields mismatch: %+v", nat)
	}
	if nat.SourceSummary.Total != 0 || nat.SourceSummary.Rules == nil || nat.SourceSummary.EnabledOutboundInterfaces == nil || nat.SourceSummary.EnabledOutboundGroups == nil {
		t.Errorf("demo source summary mismatch: %+v", nat.SourceSummary)
	}
	raw, err := json.Marshal(nat)
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload["sourceReadOnly"] != false {
		t.Errorf("demo sourceReadOnly = %v", payload["sourceReadOnly"])
	}
	if _, exists := payload["sourceNotice"]; exists {
		t.Errorf("demo sourceNotice should be omitted, got %v", payload["sourceNotice"])
	}
	for _, key := range []string{"sourceRules", "rules"} {
		if _, ok := payload[key].([]any); !ok {
			t.Errorf("demo nat %s must be an array, got %T", key, payload[key])
		}
	}
	summary := payload["sourceSummary"].(map[string]any)
	for _, key := range []string{"enabledOutboundInterfaces", "enabledOutboundGroups", "rules"} {
		if _, ok := summary[key].([]any); !ok {
			t.Errorf("demo sourceSummary %s must be an array, got %T", key, summary[key])
		}
	}
	if payload["masquerade"].(map[string]any)["enabled"] != true {
		t.Errorf("demo masquerade JSON mismatch: %+v", payload["masquerade"])
	}
}
