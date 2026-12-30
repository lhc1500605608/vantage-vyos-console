package vyos

import (
	"strings"
	"testing"
)

func TestValidateChangesAllowsGuardedInterfaceWrites(t *testing.T) {
	changes := []Change{
		ch(ActionDelete, "interfaces", "dummy", "dum0"),
		withValue(ActionSet, "10.10.20.1/24", "interfaces", "dummy", "dum0", "address"),
		ch(ActionDelete, "interfaces", "dummy", "dum0", "address"),
		withValue(ActionSet, "Lab dummy", "interfaces", "dummy", "dum0", "description"),
		ch(ActionDelete, "interfaces", "dummy", "dum0", "description"),
		ch(ActionSet, "interfaces", "dummy", "dum0", "disable"),
		ch(ActionDelete, "interfaces", "dummy", "dum0", "disable"),
		ch(ActionDelete, "interfaces", "bridge", "br0"),
		withValue(ActionSet, "192.168.50.1/24", "interfaces", "bridge", "br0", "address"),
		ch(ActionDelete, "interfaces", "bridge", "br0", "address"),
		withValue(ActionSet, "LAN bridge", "interfaces", "bridge", "br0", "description"),
		ch(ActionSet, "interfaces", "bridge", "br0", "disable"),
		ch(ActionDelete, "interfaces", "bridge", "br0", "disable"),
		withValue(ActionSet, "eth1", "interfaces", "bridge", "br0", "member", "interface"),
		ch(ActionDelete, "interfaces", "bridge", "br0", "member", "interface", "eth1"),
		ch(ActionSet, "interfaces", "ethernet", "eth1", "disable"),
		ch(ActionDelete, "interfaces", "ethernet", "eth1", "disable"),
		withValue(ActionSet, "LAN port", "interfaces", "ethernet", "eth1", "description"),
	}
	if err := ValidateChanges(changes); err != nil {
		t.Fatalf("expected guarded interface writes to pass, got %v", err)
	}
}

func TestValidateChangesRejectsUnsafeInterfaceWrites(t *testing.T) {
	bad := []Change{
		// Physical ports cannot be deleted, addressed or enabled/disabled with a value.
		ch(ActionDelete, "interfaces", "ethernet", "eth0"),
		withValue(ActionSet, "10.0.0.1/24", "interfaces", "ethernet", "eth0", "address"),
		ch(ActionDelete, "interfaces", "ethernet", "eth0", "address"),
		withValue(ActionSet, "true", "interfaces", "ethernet", "eth0", "disable"),
		{Action: ActionDelete, Path: []string{"interfaces", "ethernet", "eth0", "disable"}, Value: "x"},
		ch(ActionSet, "interfaces", "ethernet", "eth0", "mtu"),
		// Other interface types stay out of the admin allowlist.
		withValue(ActionSet, "eth0", "interfaces", "wireguard", "wg0", "disable"),
		ch(ActionSet, "interfaces", "wireguard", "wg0", "disable"),
		ch(ActionDelete, "interfaces", "wireguard", "wg0"),
		// Whole virtual interface nodes cannot be set or created implicitly.
		ch(ActionSet, "interfaces", "dummy", "dum0"),
		withValue(ActionSet, "x", "interfaces", "dummy", "dum0"),
		ch(ActionSet, "interfaces", "bridge", "br0"),
		// Invalid or misleading virtual interface names.
		withValue(ActionSet, "10.0.0.1/24", "interfaces", "dummy", "br0", "address"),
		withValue(ActionSet, "10.0.0.1/24", "interfaces", "bridge", "dum0", "address"),
		withValue(ActionSet, "10.0.0.1/24", "interfaces", "dummy", "dum01", "address"),
		withValue(ActionSet, "10.0.0.1/24", "interfaces", "dummy", "dum", "address"),
		withValue(ActionSet, "10.0.0.1/24", "interfaces", "bridge", "br10000", "address"),
		withValue(ActionSet, "eth1", "interfaces", "dummy", "dum0", "member", "interface"),
		// Address writes are IPv4 CIDR only.
		withValue(ActionSet, "fd00::1/64", "interfaces", "dummy", "dum0", "address"),
		withValue(ActionSet, "10.0.0.1", "interfaces", "dummy", "dum0", "address"),
		withValue(ActionSet, "0.0.0.0/0", "interfaces", "dummy", "dum0", "address"),
		withValue(ActionSet, "10.0.0.1/33", "interfaces", "dummy", "dum0", "address"),
		withValue(ActionSet, "10.0.0.1/24 extra", "interfaces", "bridge", "br0", "address"),
		{Action: ActionDelete, Path: []string{"interfaces", "dummy", "dum0", "address"}, Value: "10.0.0.1/24"},
		ch(ActionSet, "interfaces", "dummy", "dum0", "address"),
		// Bridge membership is a single valid interface value on set and a path
		// token on delete; wildcards and ambiguous forms are rejected.
		withValue(ActionSet, "", "interfaces", "bridge", "br0", "member", "interface"),
		withValue(ActionSet, "eth0 eth1", "interfaces", "bridge", "br0", "member", "interface"),
		withValue(ActionSet, "eth1;reboot", "interfaces", "bridge", "br0", "member", "interface"),
		ch(ActionSet, "interfaces", "bridge", "br0", "member", "interface"),
		ch(ActionDelete, "interfaces", "bridge", "br0", "member", "interface"),
		ch(ActionDelete, "interfaces", "bridge", "br0", "member", "interface", "bad/name"),
		ch(ActionSet, "interfaces", "bridge", "br0", "member", "interface", "eth1"),
		ch(ActionDelete, "interfaces", "dummy", "dum0", "member", "interface", "eth1"),
		// disable is always a valueless flag.
		withValue(ActionSet, "yes", "interfaces", "dummy", "dum0", "disable"),
		withValue(ActionSet, "yes", "interfaces", "bridge", "br0", "disable"),
		// Descriptions stay bounded.
		withValue(ActionSet, strings.Repeat("x", 81), "interfaces", "ethernet", "eth1", "description"),
	}
	for _, change := range bad {
		if err := ValidateChanges([]Change{change}); err == nil {
			t.Errorf("expected rejection for %+v", change)
		}
	}
}

func TestInterfaceWritesSurviveShellScriptQuoting(t *testing.T) {
	changes := []Change{
		withValue(ActionSet, "10.10.20.1/24", "interfaces", "dummy", "dum3", "address"),
		withValue(ActionSet, "R&D 'lab'", "interfaces", "dummy", "dum3", "description"),
		ch(ActionDelete, "interfaces", "dummy", "dum3"),
		withValue(ActionSet, "eth1", "interfaces", "bridge", "br2", "member", "interface"),
		ch(ActionDelete, "interfaces", "bridge", "br2", "member", "interface", "eth1"),
	}
	script, err := BuildApplyScript(changes, 2)
	if err != nil {
		t.Fatalf("BuildApplyScript: %v", err)
	}
	for _, want := range []string{
		"set 'interfaces' 'dummy' 'dum3' 'address' '10.10.20.1/24'",
		"set 'interfaces' 'dummy' 'dum3' 'description' 'R&D '\\''lab'\\'''",
		"delete 'interfaces' 'dummy' 'dum3'",
		"set 'interfaces' 'bridge' 'br2' 'member' 'interface' 'eth1'",
		"delete 'interfaces' 'bridge' 'br2' 'member' 'interface' 'eth1'",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("script missing %q:\n%s", want, script)
		}
	}
}
