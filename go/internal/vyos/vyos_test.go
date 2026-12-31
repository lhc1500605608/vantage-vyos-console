package vyos

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func ch(action string, path ...string) Change {
	return Change{Action: action, Path: path}
}

func withValue(action, value string, path ...string) Change {
	return Change{Action: action, Value: value, Path: path}
}

func TestValidateChangesAllowsDocumentedAPIOperations(t *testing.T) {
	changes := []Change{
		withValue(ActionSet, "accept", "firewall", "ipv4", "forward", "filter", "rule", "70", "action"),
		withValue(ActionSet, "drop", "firewall", "ipv4", "input", "filter", "default-action"),
		ch(ActionSet, "firewall", "ipv4", "forward", "filter", "rule", "70", "log"),
		ch(ActionSet, "firewall", "ipv4", "forward", "filter", "rule", "70", "disable"),
		ch(ActionDelete, "firewall", "ipv4", "output", "filter", "rule", "70"),
		withValue(ActionSet, "office", "firewall", "group", "address-group", "office", "description"),
		withValue(ActionSet, "10.0.0.0/8", "firewall", "group", "network-group", "office", "network"),
		withValue(ActionSet, "443", "firewall", "group", "port-group", "web", "port"),
		withValue(ActionSet, "aa:bb:cc:dd:ee:ff", "firewall", "group", "mac-group", "clients", "mac-address"),
		withValue(ActionSet, "8080", "nat", "destination", "rule", "10", "translation", "port"),
		ch(ActionDelete, "nat", "destination", "rule", "10"),
		withValue(ActionSet, "192.0.2.1", "protocols", "static", "route", "198.51.100.0/24", "next-hop"),
		withValue(ActionSet, "2001:db8::1", "protocols", "static", "route6", "2001:db8:1::/48", "next-hop"),
		withValue(ActionSet, "uplink", "interfaces", "ethernet", "eth0", "description"),
		ch(ActionDelete, "interfaces", "ethernet", "eth0", "description"),
		withValue(ActionSet, "managed by Vantage", "interfaces", "wireguard", "wg0", "description"),
		withValue(ActionSet, "Example", "interfaces", "wireguard", "wg0", "peer", "peer01", "description"),
		withValue(ActionSet, "peer-public-key", "interfaces", "wireguard", "wg0", "peer", "peer01", "public-key"),
		ch(ActionDelete, "interfaces", "wireguard", "wg0", "peer", "peer01"),
		withValue(ActionSet, "192.168.1.50", "service", "dhcp-server", "shared-network-name", "LAN", "subnet", "192.168.1.0/24", "static-mapping", "printer", "ip-address"),
		ch(ActionDelete, "service", "dhcp-server", "shared-network-name", "LAN", "subnet", "192.168.1.0/24", "static-mapping", "printer"),
	}
	if err := ValidateChanges(changes); err != nil {
		t.Fatalf("expected allowed changes, got %v", err)
	}
}

func TestValidateChangesRejectsProtectedAndOutOfScopePaths(t *testing.T) {
	invalid := [][]string{
		{"system", "host-name"},
		{"system", "login", "user", "vyos"},
		{"service", "ssh", "port"},
		{"service", "https", "port"},
		{"service", "https", "api", "keys"},
		{"pki", "key-pair"},
		{"container", "name", "demo"},
		{"service", "dns", "forwarding"},
		{"interfaces", "ethernet", "eth0", "address"},
		{"interfaces", "ethernet", "eth0", "vif", "10", "address"},
		{"interfaces", "wireguard", "wg0", "private-key"},
		{"protocols", "static", "route-map", "x"},
		{"protocols", "bgp", "router-id"},
		{"nat", "source", "rule", "10"},
		{"nat", "destination", "rule", "0", "description"},
		{"firewall", "name", "WAN_IN", "rule", "1"},
		{"firewall", "ipv4", "forward", "filter", "rule", "70", ".."},
		{"firewall", "ipv4", "../system", "filter", "rule", "1"},
		{"firewall", "ipv4", "forward", "filter", "rule", "70", "description; reboot"},
		{"firewall", "ipv4", "forward", "filter", "rule", "70", "value\nset system"},
		{"firewall", "ipv4", "forward", "filter", "rule", "70", "$(reboot)"},
		{"firewall", "ipv4", "forward", "filter", "rule", "70", "`id`"},
	}
	for _, path := range invalid {
		change := withValue(ActionSet, "x", path...)
		if err := ValidateChanges([]Change{change}); err == nil {
			t.Errorf("expected rejection for path %q", path)
		}
	}
}

func TestValidateChangesValueAndActionRules(t *testing.T) {
	base := []string{"firewall", "ipv4", "forward", "filter", "rule", "70", "description"}
	if err := ValidateChanges([]Change{withValue(ActionSet, "O'Reilly $(reboot); `id` \"quoted\"", base...)}); err != nil {
		t.Fatalf("literal value should be accepted because it is shell-quoted: %v", err)
	}
	badValues := []string{"line1\nset system host-name pwn", "line1\rline2", "nul\x00byte", "tab\tvalue", "del\x7fchar"}
	for _, value := range badValues {
		if err := ValidateChanges([]Change{withValue(ActionSet, value, base...)}); err == nil {
			t.Errorf("expected value with control character %q to be rejected", value)
		}
	}
	if err := ValidateChanges([]Change{withValue(ActionDelete, "unexpected", base...)}); err == nil {
		t.Fatal("delete with value must be rejected")
	}
	if err := ValidateChanges([]Change{{Action: "merge", Path: base}}); err == nil {
		t.Fatal("unknown action must be rejected")
	}
	if err := ValidateChanges(nil); err == nil {
		t.Fatal("empty change set must be rejected")
	}
	tooMany := make([]Change, MaxChanges+1)
	for i := range tooMany {
		tooMany[i] = ch(ActionSet, "firewall", "ipv4", "forward", "filter", "rule", "70", "log")
	}
	if err := ValidateChanges(tooMany); err == nil {
		t.Fatal("oversized change list must be rejected")
	}
	if _, err := BuildApplyScript([]Change{withValue(ActionSet, "x", base...)}, 0); err == nil {
		t.Fatal("zero confirm minutes must be rejected")
	}
}

func TestChangeJSONAcceptsActionVerbAndFlagWithoutValue(t *testing.T) {
	var action Change
	if err := json.Unmarshal([]byte(`{"action":"set","path":["firewall","ipv4","forward","filter","rule","70","log"]}`), &action); err != nil {
		t.Fatal(err)
	}
	if action.Action != ActionSet || action.Value != "" || len(action.Path) != 7 {
		t.Fatalf("unexpected decoded change: %+v", action)
	}
	var verb Change
	if err := json.Unmarshal([]byte(`{"verb":"delete","path":["firewall","ipv4","forward","filter","rule","70"],"value":""}`), &verb); err != nil {
		t.Fatal(err)
	}
	if verb.Action != ActionDelete || verb.Value != "" {
		t.Fatalf("unexpected verb alias decode: %+v", verb)
	}
	for _, raw := range []string{
		`{"action":"set","verb":"delete","path":["firewall"]}`,
		`{"action":"set","path":["firewall"],"unknown":true}`,
		`{"action":1,"path":["firewall"]}`,
	} {
		var bad Change
		if err := json.Unmarshal([]byte(raw), &bad); err == nil {
			t.Errorf("expected decode error for %s", raw)
		}
	}
}

func TestBuildApplyScriptQuotesLiteralsAndUsesValuelessFlags(t *testing.T) {
	changes := []Change{
		withValue(ActionSet, "O'Reilly $(reboot); `id` \"q\"", "firewall", "ipv4", "forward", "filter", "rule", "70", "description"),
	}
	changes = append(changes, ch(ActionSet, "firewall", "ipv4", "forward", "filter", "rule", "70", "log"))
	changes = append(changes, ch(ActionDelete, "firewall", "ipv4", "forward", "filter", "rule", "71"))
	script, err := BuildApplyScript(changes, 2)
	if err != nil {
		t.Fatalf("BuildApplyScript: %v", err)
	}
	if !strings.Contains(script, "source /opt/vyatta/etc/functions/script-template") {
		t.Fatal("script must use fixed VyOS script template")
	}
	quoted := `'O'\''Reilly $(reboot); ` + "`id`" + ` "q"'`
	if !strings.Contains(script, quoted) {
		t.Fatalf("expected shell-quoted literal %q in script:\n%s", quoted, script)
	}
	if !strings.Contains(script, "set 'firewall' 'ipv4' 'forward' 'filter' 'rule' '70' 'log' ||") {
		t.Fatalf("valueless set flag must render without a trailing value:\n%s", script)
	}
	if !strings.Contains(script, "delete 'firewall' 'ipv4' 'forward' 'filter' 'rule' '71' ||") {
		t.Fatalf("delete path missing:\n%s", script)
	}
	if !strings.Contains(script, "commit-confirm 2 no-prompt") {
		t.Fatalf("numeric minutes must precede no-prompt:\n%s", script)
	}
	load := BuildLoadCommitScript("/config/vantage/guardd/snapshots/tx-pre-abc.boot")
	if strings.Contains(load, "confirm") {
		t.Fatalf("LoadCommit script must never issue confirm:\n%s", load)
	}
	if strings.Contains(load, "save") {
		t.Fatalf("LoadCommit script must not save unverified rollback:\n%s", load)
	}
	if !strings.Contains(BuildConfirmScript(), "confirm ||") {
		t.Fatal("confirm script missing confirm")
	}
	if !strings.Contains(BuildSaveScript(), "save ||") {
		t.Fatal("save script missing save")
	}
	nativeScript := BuildNativeSnapshotScript()
	if !strings.Contains(nativeScript, "save /dev/stdout ||") {
		t.Fatalf("native snapshot script must save unmasked config to stdout: %s", nativeScript)
	}
	allScript := BuildCaptureAllScript("MK_")
	for _, want := range []string{"MK_JSON_BEGIN", "MK_JSON_END", "MK_CMDS_BEGIN", "MK_CMDS_END", "MK_NATIVE_BEGIN", "MK_NATIVE_END", "save /dev/stdout ||"} {
		if !strings.Contains(allScript, want) {
			t.Fatalf("BuildCaptureAllScript missing %q:\n%s", want, allScript)
		}
	}
	fpScript := BuildCaptureFingerprintScript("FP_")
	if !strings.Contains(fpScript, "FP_JSON_BEGIN") || !strings.Contains(fpScript, "show configuration json") || strings.Contains(fpScript, "save /dev/stdout") {
		t.Fatalf("BuildCaptureFingerprintScript unexpected:\n%s", fpScript)
	}
}

func TestFingerprintMatchesCanonicalNodeStyleSha256(t *testing.T) {
	raw := []byte(`{
		"system": {"host-name": "r<x>&y", "empty": null, "login": {"user": {"vyos": {"authentication": {"encrypted-password": "secret"}}}}},
		"firewall": {"ipv4": {}, "group": {"address-group": {"office": {}}}},
		"interfaces": {"ethernet": {"eth0": {"description": "O'Reilly", "address": ["192.0.2.1/24"]}}, "loopback": {"lo": {}}},
		"service": {"https": {"api": {"keys": {"id": {"k1": {"key": "abc"}}}}}},
		"numbers": [3, 2, 1], "enabled": true, "disabled": false
	}`)
	canonical := `{"disabled":false,"enabled":true,"firewall":{"group":{"address-group":{"office":{}}}},"interfaces":{"ethernet":{"eth0":{"address":["192.0.2.1/24"],"description":"O'Reilly"}},"loopback":{"lo":{}}},"numbers":[3,2,1],"service":{"https":{"api":{"keys":{"id":{"k1":{"key":"abc"}}}}}},"system":{"empty":null,"host-name":"r<x>&y","login":{"user":{"vyos":{"authentication":{"encrypted-password":"secret"}}}}}}`
	digest := sha256.Sum256([]byte(canonical))
	want := hex.EncodeToString(digest[:])
	got, err := FingerprintJSON(raw)
	if err != nil {
		t.Fatalf("FingerprintJSON: %v", err)
	}
	if got != want {
		t.Fatalf("fingerprint mismatch\n got %s\nwant %s\ncanonical used: %s", got, want, canonical)
	}
	changed := []byte(strings.Replace(string(raw), `"disabled": false`, `"disabled": true`, 1))
	other, err := FingerprintJSON(changed)
	if err != nil {
		t.Fatal(err)
	}
	if other == got {
		t.Fatal("changing a leaf must change fingerprint")
	}
	// Removing an empty container must not change the fingerprint.
	withoutEmpty := []byte(strings.Replace(string(raw), `"firewall": {"ipv4": {}, "group": {"address-group": {"office": {}}}}`, `"firewall": {"group": {"address-group": {"office": {}}}}`, 1))
	same, err := FingerprintJSON(withoutEmpty)
	if err != nil {
		t.Fatal(err)
	}
	if same != got {
		t.Fatal("empty container nodes should be pruned for fingerprint stability")
	}
	for _, bad := range []string{``, `[]`, `{"a":1} trailing`, `{bad}`} {
		if _, err := FingerprintJSON([]byte(bad)); err == nil {
			t.Errorf("expected invalid JSON rejection for %q", bad)
		}
	}
}

func TestRedactCommandLineHidesSecretLeaves(t *testing.T) {
	cases := []string{
		`set service https api keys id vantage key 'supersecret'`,
		`set interfaces wireguard wg0 private-key 'private'`,
		`set system login user vyos authentication encrypted-password 'hash'`,
		`set interfaces wireguard wg0 peer p1 preshared-key 'psk'`,
	}
	for _, line := range cases {
		redacted := RedactCommandLine(line)
		if strings.Contains(redacted, "supersecret") || strings.Contains(redacted, "'private'") || strings.Contains(redacted, "'hash'") || strings.Contains(redacted, "'psk'") {
			t.Errorf("sensitive value leaked in %q", redacted)
		}
		if !strings.Contains(redacted, "<redacted>") {
			t.Errorf("expected redaction marker in %q", redacted)
		}
	}
	plain := `set interfaces ethernet eth0 description 'uplink'`
	if RedactCommandLine(plain) != plain {
		t.Fatalf("plain description should not be redacted")
	}
}
