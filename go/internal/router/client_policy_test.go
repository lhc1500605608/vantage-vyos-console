package router

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"vantage/internal/changes"
)

func policyTestTime(t *testing.T, zone string, value string) time.Time {
	t.Helper()
	loc, err := time.LoadLocation(zone)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := time.ParseInLocation("2006-01-02 15:04", value, loc)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func TestPolicyScheduleWeeklyOvernightAndTransitions(t *testing.T) {
	p := ClientPolicy{
		ScheduleEnabled: true, Timezone: "Asia/Shanghai",
		Windows: []PolicyWindow{{Days: []int{1, 3}, Start: "22:00", End: "07:00"}},
	}
	cases := []struct {
		time    string
		active  bool
		nextISO string
	}{
		{"2027-01-04 21:59", false, "2027-01-04T22:00:00+08:00"}, // Monday just before
		{"2027-01-04 22:00", true, "2027-01-05T07:00:00+08:00"},  // inclusive start
		{"2027-01-05 06:59", true, "2027-01-05T07:00:00+08:00"},  // Tuesday morning from Monday
		{"2027-01-05 07:00", false, "2027-01-06T22:00:00+08:00"}, // exclusive end
		{"2027-01-06 23:30", true, "2027-01-07T07:00:00+08:00"},  // Wednesday
		{"2027-01-07 06:59", true, "2027-01-07T07:00:00+08:00"},
		{"2027-01-07 07:00", false, "2027-01-11T22:00:00+08:00"}, // next Monday
	}
	for _, tc := range cases {
		now := policyTestTime(t, "Asia/Shanghai", tc.time)
		active, next, err := policyScheduleAt(p, now)
		if err != nil {
			t.Fatalf("%s: %v", tc.time, err)
		}
		if active != tc.active {
			t.Errorf("%s active=%v want %v", tc.time, active, tc.active)
		}
		if next == nil || next.Format(time.RFC3339) != tc.nextISO {
			t.Errorf("%s next=%v want %s", tc.time, next, tc.nextISO)
		}
	}
}

func TestPolicyScheduleSameDayAndTimezoneConversion(t *testing.T) {
	p := ClientPolicy{ScheduleEnabled: true, Timezone: "America/New_York", Windows: []PolicyWindow{{Days: []int{7}, Start: "09:00", End: "12:30"}}}
	// Sunday 14:00 UTC is Sunday 09:00 EST (standard time in January).
	now := time.Date(2027, 1, 10, 14, 0, 0, 0, time.UTC)
	active, next, err := policyScheduleAt(p, now)
	if err != nil || !active {
		t.Fatalf("expected active at NY Sunday 09:00: active=%v err=%v", active, err)
	}
	if next == nil || !next.Equal(time.Date(2027, 1, 10, 17, 30, 0, 0, time.UTC)) {
		t.Fatalf("unexpected end transition: %v", next)
	}
	active, _, _ = policyScheduleAt(p, time.Date(2027, 1, 10, 17, 30, 0, 0, time.UTC))
	if active {
		t.Fatal("window must end at 12:30 local")
	}
	p.ScheduleEnabled = false
	active, next, _ = policyScheduleAt(p, now)
	if active || next != nil {
		t.Fatal("disabled schedule must not be active or expose next transition")
	}
}

func TestPolicyWindowStorageRoundTrip(t *testing.T) {
	windows := []PolicyWindow{{Days: []int{1, 2, 3, 4, 5}, Start: "22:00", End: "07:00"}, {Days: []int{6, 7}, Start: "00:00", End: "23:59"}}
	decoded := decodePolicyWindows(encodePolicyWindows(windows))
	if len(decoded) != 2 || len(decoded[0].Days) != 5 || decoded[0].End != "07:00" || len(decoded[1].Days) != 2 || decoded[1].Start != "00:00" {
		t.Fatalf("window round trip failed: %+v", decoded)
	}
	if got := decodePolicyWindows("not-json"); len(got) != 0 {
		t.Fatalf("invalid persisted windows must be ignored: %+v", got)
	}
}

func TestNormalizePolicyInputValidation(t *testing.T) {
	valid := clientPolicyInput{UploadKbps: 512, DownloadKbps: 1024, ScheduleEnabled: true, Timezone: "Asia/Tokyo", Windows: []PolicyWindow{{Days: []int{7, 1, 1}, Start: "22:00", End: "07:00"}}}
	if err := normalizePolicyInput(&valid); err != nil {
		t.Fatal(err)
	}
	if len(valid.Windows) != 1 || len(valid.Windows[0].Days) != 2 || valid.Windows[0].Days[0] != 1 || valid.Windows[0].Days[1] != 7 {
		t.Fatalf("days not canonicalized: %+v", valid.Windows)
	}
	// Duplicate windows are collapsed.
	valid.Windows = append(valid.Windows, valid.Windows[0])
	if err := normalizePolicyInput(&valid); err != nil || len(valid.Windows) != 1 {
		t.Fatalf("duplicate windows not collapsed: %v %+v", err, valid.Windows)
	}
	bad := []clientPolicyInput{
		{UploadKbps: 32, Timezone: "UTC"},
		{DownloadKbps: 1000001, Timezone: "UTC"},
		{UploadKbps: 0, DownloadKbps: 0, ScheduleEnabled: false, Timezone: "UTC"},
		{UploadKbps: 128, Timezone: "Not/AZone"},
		{UploadKbps: 128, Timezone: "UTC", Windows: []PolicyWindow{{Days: []int{1}, Start: "10:00", End: "10:00"}}},
		{UploadKbps: 128, ScheduleEnabled: true, Timezone: "UTC", Windows: nil},
		{UploadKbps: 128, Timezone: "UTC", Windows: []PolicyWindow{{Days: []int{}, Start: "10:00", End: "11:00"}}},
		{UploadKbps: 128, Timezone: "UTC", Windows: []PolicyWindow{{Days: []int{8}, Start: "10:00", End: "11:00"}}},
		{UploadKbps: 128, Timezone: "UTC", Windows: []PolicyWindow{{Days: []int{1}, Start: "9:00", End: "11:00"}}},
	}
	for i, in := range bad {
		if err := normalizePolicyInput(&in); err == nil {
			t.Errorf("case %d unexpectedly valid: %+v", i, in)
		}
	}
	// Schedule disabled may still keep saved windows while rate applies.
	kept := clientPolicyInput{UploadKbps: 128, Timezone: "UTC", Windows: []PolicyWindow{{Days: []int{1}, Start: "10:00", End: "11:00"}}}
	if err := normalizePolicyInput(&kept); err != nil || len(kept.Windows) != 1 {
		t.Fatalf("inactive windows should be retained: %v", err)
	}
	for _, id := range []string{"mac:AA:BB:CC:DD:EE:FF", "ip:2001:0DB8::1", "10.0.0.5", "client-a"} {
		if _, err := normalizePolicyClientID(id); err != nil {
			t.Errorf("id %q rejected: %v", id, err)
		}
	}
	for _, id := range []string{"", "mac:bad", "ip:bad", "../x", "a b"} {
		if _, err := normalizePolicyClientID(id); err == nil {
			t.Errorf("id %q accepted", id)
		}
	}
}

func policySetValues(ops []changes.VyosOp) string {
	lines := []string{}
	for _, op := range ops {
		val := ""
		if op.Value != nil {
			val = "=" + *op.Value
		}
		lines = append(lines, op.Op+" "+strings.Join(op.Path, " ")+val)
	}
	return strings.Join(lines, "\n")
}

func policyTestClient() *ClientData {
	return &ClientData{Clients: []ClientDevice{{
		ClientDevice: changes.ClientDevice{ID: "mac:aa:bb:cc:dd:ee:ff", IP: "10.0.0.50", Mac: "aa:bb:cc:dd:ee:ff", Online: true},
		IPs:          []string{"10.0.0.50", "fe80::1", "2001:db8::50"}, Interface: changes.Ptr("eth0"),
	}}}
}

func TestPolicyPlanCombinedShaperAndIdempotence(t *testing.T) {
	now := time.Date(2027, 1, 10, 14, 0, 0, 0, time.UTC)
	policy := ClientPolicy{ClientID: "mac:aa:bb:cc:dd:ee:ff", UploadKbps: 512, DownloadKbps: 1024, Timezone: "UTC", desired: true}
	wan := &WanData{Summary: WanSummary{DefaultEgressInterfaces: []string{"eth0"}}}
	engine := &clientPolicyEngine{}
	plan := engine.buildPlan([]ClientPolicy{policy}, configMap{}, changes.FirewallSet{}, configMap{}, policyTestClient(), wan, nil, now, "")
	text := policySetValues(plan.ops)
	name := qosPolicyName("eth0")
	for _, want := range []string{
		"set qos policy shaper " + name + " bandwidth=10000000kbit",
		"set qos policy shaper " + name + " default bandwidth=1000000kbit",
		"set qos policy shaper " + name + " class 10 bandwidth=1024kbit",
		"set qos policy shaper " + name + " class 10 ceiling=1024kbit",
		"set qos policy shaper " + name + " class 10 match client ip destination address=10.0.0.50",
		"set qos policy shaper " + name + " class 11 bandwidth=512kbit",
		"set qos policy shaper " + name + " class 11 ceiling=512kbit",
		"set qos policy shaper " + name + " class 11 match client ip source address=10.0.0.50",
		"set qos interface eth0 egress=" + name,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing operation %q\n%s", want, text)
		}
	}
	if !plan.qosChanged || !plan.outcomes[policy.ClientID].rateApplied || plan.outcomes[policy.ClientID].blocked {
		t.Fatalf("unexpected outcome: changed=%v outcome=%+v", plan.qosChanged, plan.outcomes[policy.ClientID])
	}
	// Simulate the committed QoS subtree and matching stored signature.
	qosRaw := configMap{"policy": map[string]any{"shaper": map[string]any{name: map[string]any{}}}, "interface": map[string]any{"eth0": map[string]any{"egress": name}}}
	again := engine.buildPlan([]ClientPolicy{policy}, configMap{"qos": qosRaw}, changes.FirewallSet{}, qosRaw, policyTestClient(), wan, nil, now, plan.qosSignature)
	if again.qosChanged || len(again.ops) != 0 || !again.outcomes[policy.ClientID].rateApplied {
		t.Fatalf("idempotence failed: changed=%v ops=%d outcome=%+v", again.qosChanged, len(again.ops), again.outcomes[policy.ClientID])
	}
	// Losing the owned binding externally must self-heal even with untouched signature.
	missingRaw := configMap{"policy": map[string]any{"shaper": map[string]any{name: map[string]any{}}}, "interface": map[string]any{"eth0": map[string]any{}}}
	healed := engine.buildPlan([]ClientPolicy{policy}, configMap{"qos": missingRaw}, changes.FirewallSet{}, missingRaw, policyTestClient(), wan, nil, now, plan.qosSignature)
	if !healed.qosChanged || !strings.Contains(policySetValues(healed.ops), "set qos interface eth0 egress="+name) {
		t.Fatalf("missing binding not healed: %v", healed.qosChanged)
	}
}

func TestPolicyPlanRefusesForeignQoSPolicy(t *testing.T) {
	now := time.Date(2027, 1, 10, 14, 0, 0, 0, time.UTC)
	policy := ClientPolicy{ClientID: "mac:aa:bb:cc:dd:ee:ff", DownloadKbps: 1024, Timezone: "UTC", desired: true}
	wan := &WanData{}
	qosRaw := configMap{"policy": map[string]any{"shaper": map[string]any{"admin-shape": map[string]any{}}}, "interface": map[string]any{"eth0": map[string]any{"egress": "admin-shape"}}}
	engine := &clientPolicyEngine{}
	plan := engine.buildPlan([]ClientPolicy{policy}, configMap{"qos": qosRaw}, changes.FirewallSet{}, qosRaw, policyTestClient(), wan, nil, now, "")
	o := plan.outcomes[policy.ClientID]
	if len(plan.ops) != 0 || o.rateApplied || len(o.errors) == 0 || !strings.Contains(strings.Join(o.errors, ","), "已有其他 QoS") {
		t.Fatalf("foreign QoS should be reported without overwrite: ops=%d outcome=%+v", len(plan.ops), o)
	}
}

func TestPolicyPlanScheduleBlockIPv4AndRoutableIPv6(t *testing.T) {
	// Monday 23:00 Asia/Shanghai is inside the Monday 22:00-07:00 window.
	now := policyTestTime(t, "Asia/Shanghai", "2027-01-04 23:00")
	policy := ClientPolicy{ClientID: "mac:aa:bb:cc:dd:ee:ff", ScheduleEnabled: true, Windows: []PolicyWindow{{Days: []int{1}, Start: "22:00", End: "07:00"}}, Timezone: "Asia/Shanghai", desired: true}
	engine := &clientPolicyEngine{}
	wan := &WanData{}
	plan := engine.buildPlan([]ClientPolicy{policy}, configMap{}, changes.FirewallSet{}, configMap{}, policyTestClient(), wan, []int{10}, now, "")
	text := policySetValues(plan.ops)
	if strings.Contains(text, "firewall ipv4 forward filter rule 10 ") {
		t.Fatalf("reserved rule id was reused:\n%s", text)
	}
	for _, want := range []string{
		"set firewall ipv4 forward filter rule 20 action=drop",
		"set firewall ipv4 forward filter rule 20 source address=10.0.0.50",
		"set firewall ipv6 forward filter rule 30 action=drop",
		"set firewall ipv6 forward filter rule 30 source address=2001:db8::50",
		"set firewall ipv4 forward filter rule 20 description=[VP:schedule:mac:aa:bb:cc:dd:ee:ff] 分时段断网",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing block operation %q\n%s", want, text)
		}
	}
	if strings.Contains(text, "fe80::1") {
		t.Fatalf("link-local address must not be used for forwarding block:\n%s", text)
	}
	if !plan.outcomes[policy.ClientID].blocked {
		t.Fatal("blocked outcome not planned")
	}
	// Existing exact rules make the plan idempotent.
	rules := changes.FirewallSet{changes.ChainForward: &changes.FirewallChainState{
		Name: changes.ChainForward,
		Rules: []changes.FirewallRule{
			{ID: 20, Family: "ipv4", ManagedBy: changes.Ptr("schedule"), ClientID: changes.Ptr(policy.ClientID), Source: changes.Ptr("10.0.0.50"), Enabled: true, Action: "drop"},
		},
		IPv6: &changes.FirewallIPv6Chain{Configured: true, Rules: []changes.FirewallRule{
			{ID: 30, Family: "ipv6", ManagedBy: changes.Ptr("schedule"), ClientID: changes.Ptr(policy.ClientID), Source: changes.Ptr("2001:db8::50"), Enabled: true, Action: "drop"},
		}},
	}}
	again := engine.buildPlan([]ClientPolicy{policy}, configMap{}, rules, configMap{}, policyTestClient(), wan, nil, now, "")
	if len(again.ops) != 0 || !again.outcomes[policy.ClientID].blocked {
		t.Fatalf("existing schedule rules not recognized: ops=%v outcome=%+v", policySetValues(again.ops), again.outcomes[policy.ClientID])
	}
	// Outside the window the owned rules are removed.
	day := policyTestTime(t, "Asia/Shanghai", "2027-01-05 08:00")
	dayPlan := engine.buildPlan([]ClientPolicy{policy}, configMap{}, rules, configMap{}, policyTestClient(), wan, nil, day, "")
	dayText := policySetValues(dayPlan.ops)
	if !strings.Contains(dayText, "delete firewall ipv4 forward filter rule 20") || !strings.Contains(dayText, "delete firewall ipv6 forward filter rule 30") || dayPlan.outcomes[policy.ClientID].blocked {
		t.Fatalf("inactive window did not remove rules: %s", dayText)
	}
}

func TestPolicyPlanOfflineWaitsAndTombstoneCleanup(t *testing.T) {
	now := policyTestTime(t, "UTC", "2027-01-04 23:00")
	policy := ClientPolicy{ClientID: "mac:aa:bb:cc:dd:ee:ff", ScheduleEnabled: true, Windows: []PolicyWindow{{Days: []int{1}, Start: "22:00", End: "07:00"}}, Timezone: "UTC", desired: true}
	engine := &clientPolicyEngine{}
	offline := &ClientData{Clients: []ClientDevice{}}
	plan := engine.buildPlan([]ClientPolicy{policy}, configMap{}, changes.FirewallSet{}, configMap{}, offline, &WanData{}, nil, now, "")
	if len(plan.ops) != 0 || plan.outcomes[policy.ClientID].blocked || len(plan.outcomes[policy.ClientID].waits) == 0 {
		t.Fatalf("offline active window should wait without fabricating a target: %+v", plan.outcomes[policy.ClientID])
	}
	// Tombstone removes previously applied rules and owned shaping.
	policy.desired = false
	policy.UploadKbps = 512
	rules := changes.FirewallSet{changes.ChainForward: &changes.FirewallChainState{Name: changes.ChainForward, Rules: []changes.FirewallRule{
		{ID: 10, Family: "ipv4", ManagedBy: changes.Ptr("schedule"), ClientID: changes.Ptr(policy.ClientID), Source: changes.Ptr("10.0.0.50"), Enabled: true, Action: "drop"},
	}}}
	name := qosPolicyName("eth0")
	qosRaw := configMap{"policy": map[string]any{"shaper": map[string]any{name: map[string]any{}}}, "interface": map[string]any{"eth0": map[string]any{"egress": name}}}
	remove := engine.buildPlan([]ClientPolicy{policy}, configMap{"qos": qosRaw}, rules, qosRaw, policyTestClient(), &WanData{Summary: WanSummary{DefaultEgressInterfaces: []string{"eth0"}}}, nil, now, "old-signature")
	text := policySetValues(remove.ops)
	for _, want := range []string{"delete firewall ipv4 forward filter rule 10", "delete qos interface eth0 egress", "delete qos policy shaper " + name} {
		if !strings.Contains(text, want) {
			t.Errorf("cleanup missing %q\n%s", want, text)
		}
	}
	if remove.qosChanged && strings.Contains(text, "\nset ") {
		t.Fatalf("tombstone must not create new owned config:\n%s", text)
	}
}

func TestPolicyTargetsIgnoreUnroutableAddresses(t *testing.T) {
	dev := &ClientDevice{ClientDevice: changes.ClientDevice{IP: "192.168.50.8"}, IPs: []string{"fe80::1", "169.254.1.1", "127.0.0.1", "192.168.50.8", "fd12::8"}}
	v4, has, list := policyTargets(dev)
	if !has || v4 != netip.MustParseAddr("192.168.50.8") || len(list) != 2 {
		t.Fatalf("unexpected policy targets: v4=%v has=%v list=%+v", v4, has, list)
	}
	if list[0].Family != "ipv4" || list[1].Family != "ipv6" || list[1].Text != "fd12::8" {
		t.Fatalf("unexpected target families: %+v", list)
	}
	if _, hasV4, _ := policyTargets(&ClientDevice{IPs: []string{"fe80::1"}}); hasV4 {
		t.Fatal("link-local should not be an IPv4 rate target")
	}
}
