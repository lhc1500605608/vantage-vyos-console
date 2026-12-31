package vyos

import "testing"

func TestManagedQoSPolicyAllowlist(t *testing.T) {
	name := "vantage-client-0123456789"
	base := []string{"qos", "policy", "shaper", name}
	valid := []Change{
		{Action: ActionSet, Path: append(append([]string{}, base...), "description"), Value: "Vantage managed per-client traffic shaping"},
		{Action: ActionSet, Path: append(append([]string{}, base...), "bandwidth"), Value: "1001536kbit"},
		{Action: ActionSet, Path: append(append([]string{}, base...), "default", "bandwidth"), Value: "1000000kbit"},
		{Action: ActionSet, Path: append(append([]string{}, base...), "default", "ceiling"), Value: "1001536kbit"},
		{Action: ActionSet, Path: append(append([]string{}, base...), "class", "10", "bandwidth"), Value: "1024kbit"},
		{Action: ActionSet, Path: append(append([]string{}, base...), "class", "10", "ceiling"), Value: "1024kbit"},
		{Action: ActionSet, Path: append(append([]string{}, base...), "class", "10", "match", "client", "ip", "source", "address"), Value: "10.0.0.50"},
		{Action: ActionSet, Path: append(append([]string{}, base...), "class", "11", "match", "client", "ip", "destination", "address"), Value: "10.0.0.50"},
		{Action: ActionSet, Path: []string{"qos", "interface", "eth0", "egress"}, Value: name},
		{Action: ActionDelete, Path: []string{"qos", "interface", "eth0", "egress"}},
		{Action: ActionDelete, Path: append([]string{}, base...)},
	}
	for i, c := range valid {
		if err := ValidateChanges([]Change{c}); err != nil {
			t.Errorf("valid change %d rejected: %v", i, err)
		}
	}
	invalid := []Change{
		{Action: ActionSet, Path: []string{"qos", "policy", "shaper", "admin-shape", "bandwidth"}, Value: "1000kbit"},
		{Action: ActionDelete, Path: []string{"qos", "policy", "shaper", "admin-shape"}},
		{Action: ActionSet, Path: []string{"qos", "interface", "eth0", "egress"}, Value: "admin-shape"},
		{Action: ActionSet, Path: []string{"qos", "interface", "eth0", "ingress"}, Value: name},
		{Action: ActionDelete, Path: append(append([]string{}, base...), "description")},
		{Action: ActionSet, Path: append(append([]string{}, base...), "description"), Value: "custom"},
		{Action: ActionSet, Path: append(append([]string{}, base...), "bandwidth"), Value: "1gbit"},
		{Action: ActionSet, Path: append(append([]string{}, base...), "class", "1", "bandwidth"), Value: "1024kbit"},
		{Action: ActionSet, Path: append(append([]string{}, base...), "class", "4096", "ceiling"), Value: "1024kbit"},
		{Action: ActionSet, Path: append(append([]string{}, base...), "class", "10", "match", "client", "ip", "source", "address"), Value: "2001:db8::1"},
		{Action: ActionSet, Path: append(append([]string{}, base...), "class", "10", "match", "client", "ip", "source", "address"), Value: "0.0.0.0"},
		{Action: ActionSet, Path: append(append([]string{}, base...), "class", "10", "match", "other", "ip", "source", "address"), Value: "10.0.0.50"},
		{Action: ActionSet, Path: append(append([]string{}, base...), "default", "priority"), Value: "1"},
		{Action: ActionSet, Path: []string{"qos", "policy", "shaper"}, Value: "x"},
		{Action: ActionDelete, Path: []string{"qos", "interface", "eth0", "egress"}, Value: "x"},
	}
	for i, c := range invalid {
		if err := ValidateChanges([]Change{c}); err == nil {
			t.Errorf("invalid change %d accepted: %#v", i, c)
		}
	}
}
