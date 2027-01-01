package vyos

import (
	"strings"
	"testing"
)

func TestValidateChangesAllowsOnlyConstrainedPPPoeMetadataLeaves(t *testing.T) {
	valid := [][]Change{
		{{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe0", "description"}, Value: "主用线路"}},
		{{Action: ActionDelete, Path: []string{"interfaces", "pppoe", "pppoe0", "description"}}},
		{{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe0", "mtu"}, Value: "1400"}},
		{{Action: ActionDelete, Path: []string{"interfaces", "pppoe", "pppoe0", "mtu"}}},
		{{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe0", "disable"}}},
		{{Action: ActionDelete, Path: []string{"interfaces", "pppoe", "pppoe0", "disable"}}},
		{{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe9999", "description"}, Value: "max index"}},
		{{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe0", "mtu"}, Value: "576"}},
		{{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe0", "mtu"}, Value: "9000"}},
		{{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe1", "source-interface"}, Value: "eth0"}},
		{{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe1", "authentication", "username"}, Value: "vault-resolved-user"}},
		{{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe1", "authentication", "password"}, Value: "vault-resolved-password"}},
		{{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe1", "mru"}, Value: "1492"}},
		{{Action: ActionDelete, Path: []string{"interfaces", "pppoe", "pppoe1"}}},
	}
	badDelete := Change{Action: ActionDelete, Path: []string{"interfaces", "pppoe", "eth0"}}
	if err := ValidateChanges([]Change{badDelete}); err == nil {
		t.Errorf("delete of invalid PPPoE interface name unexpectedly allowed")
	}
	for i, changes := range valid {
		if err := ValidateChanges(changes); err != nil {
			t.Errorf("valid[%d] rejected: %v", i, err)
		}
	}
}

func TestValidateChangesRejectsPPPoeSecretsArbitraryPathsAndValues(t *testing.T) {
	invalid := []Change{
		{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe0", "authentication", "username"}, Value: ""},
		{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe1", "authentication", "password"}, Value: strings.Repeat("x", 257)},
		{Action: ActionDelete, Path: []string{"interfaces", "pppoe", "pppoe1", "authentication", "password"}},
		{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe1", "authentication"}, Value: "secret"},
		{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe1", "source-interface"}, Value: "bad interface"},
		{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe1", "mru"}, Value: "9001"},
		{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe1", "default-route-distance"}, Value: "300"},
		{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe1", "address", "203.0.113.5/32"}},

		{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe1", "description", "extra"}, Value: "主用"},
		{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe1", "disable"}, Value: "yes"},
		{Action: ActionSet, Path: []string{"interfaces", "pppoe", "eth0", "description"}, Value: "主用"},
		{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe", "description"}, Value: "主用"},
		{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe00000", "description"}, Value: "主用"},
		{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe-1", "description"}, Value: "主用"},
		{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe0", "description"}, Value: "   "},
		{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe0", "description"}, Value: strings.Repeat("长", 61)},
		{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe0", "description"}, Value: "bad\nline"},
		{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe0", "mtu"}, Value: "575"},
		{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe0", "mtu"}, Value: "9001"},
		{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe0", "mtu"}, Value: "1492; reboot"},
		{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe0", "mtu"}, Value: "+1492"},
		{Action: ActionDelete, Path: []string{"interfaces", "pppoe", "pppoe0", "mtu"}, Value: "1492"},
		{Action: ActionSet, Path: []string{"interfaces", "pppoe", "pppoe0", "description"}, Value: "bad\ttab"},
	}
	for i, change := range invalid {
		if err := ValidateChanges([]Change{change}); err == nil {
			t.Errorf("invalid[%d] unexpectedly allowed: %+v", i, change)
		}
	}
	// Adjacent interface writes remain intact and are not accidentally blocked.
	allowed := []Change{{Action: ActionSet, Path: []string{"interfaces", "ethernet", "eth0", "description"}, Value: "LAN"}}
	if err := ValidateChanges(allowed); err != nil {
		t.Errorf("ethernet description should remain writable: %v", err)
	}
}
