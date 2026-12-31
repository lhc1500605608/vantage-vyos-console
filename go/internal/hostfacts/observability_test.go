package hostfacts

import (
	"context"
	"testing"
	"testing/fstest"
	"time"
)

func TestISCLeasesParsingAndAutoDiscovery(t *testing.T) {
	now := time.Date(2026, 12, 31, 14, 0, 0, 0, time.UTC)
	iscContent := `# The format of this file is documented in the dhcpd.leases(5) manual page.
lease 192.168.10.20 {
  starts 4 2026/12/31 12:00:00;
  ends 4 2026/12/31 13:00:00;
  binding state expired;
  hardware ethernet 00:11:22:33:44:55;
  client-hostname "old-host";
}
lease 192.168.10.20 {
  starts 4 2026/12/31 13:30:00;
  ends 4 2026/12/31 15:30:00;
  binding state active;
  hardware ethernet 00:11:22:33:44:55;
  client-hostname "workstation-a";
}
lease 192.168.10.21 {
  starts 4 2026/12/31 10:00:00;
  ends 4 2026/12/31 11:00:00;
  binding state free;
  hardware ethernet aa:bb:cc:dd:ee:ff;
}
`
	fsys := fstest.MapFS{
		"config/dhcpd.leases": &fstest.MapFile{Data: []byte(iscContent)},
	}
	c := New(Options{FS: fsys, Now: func() time.Time { return now }, Runner: missingRunner()})
	facts := c.Leases(context.Background())

	if !facts.Available {
		t.Fatalf("expected leases available, errors=%v", facts.Errors)
	}
	if len(facts.Errors) != 0 {
		t.Fatalf("expected no errors when fallback ISC leases succeeded, got %v", facts.Errors)
	}
	if len(facts.Items) != 2 {
		t.Fatalf("got %d leases, want 2 (deduplicated last-entry-wins)", len(facts.Items))
	}
	l20 := leaseByAddress(t, facts, "192.168.10.20")
	if l20.State != LeaseStateActive || l20.Hostname != "workstation-a" || l20.HWAddr != "00:11:22:33:44:55" {
		t.Fatalf("unexpected 192.168.10.20 lease: %+v", l20)
	}
	if l20.RemainingSeconds == nil || *l20.RemainingSeconds != 5400 {
		t.Fatalf("expected remaining 5400s, got %v", l20.RemainingSeconds)
	}
	l21 := leaseByAddress(t, facts, "192.168.10.21")
	if l21.State != LeaseStateExpired {
		t.Fatalf("expected 192.168.10.21 expired, got %s", l21.State)
	}
}

func TestConntrackProcfsParsingAndSorting(t *testing.T) {
	procData := `ipv4     2 tcp      6 431999 ESTABLISHED src=10.0.0.5 dst=1.1.1.1 sport=51234 dport=443 packets=12 bytes=1840 src=1.1.1.1 dst=203.0.113.2 sport=443 dport=51234 packets=14 bytes=8920 [ASSURED] mark=0 use=2
ipv4     2 udp      17 28 src=10.0.0.8 dst=8.8.8.8 sport=53100 dport=53 packets=2 bytes=140 src=8.8.8.8 dst=203.0.113.2 sport=53 dport=53100 packets=2 bytes=280 [ASSURED] mark=0 use=2
ipv6    10 tcp      6 3590 ESTABLISHED src=2001:db8::10 dst=2606:4700:4700::1111 sport=44000 dport=443 packets=50 bytes=4000 src=2606:4700:4700::1111 dst=2001:db8::10 sport=443 dport=44000 packets=80 bytes=95000 [ASSURED] mark=0 use=2
`
	fsys := fstest.MapFS{
		"proc/net/nf_conntrack":                      &fstest.MapFile{Data: []byte(procData)},
		"proc/sys/net/netfilter/nf_conntrack_count":  &fstest.MapFile{Data: []byte("3\n")},
		"proc/sys/net/netfilter/nf_conntrack_max":    &fstest.MapFile{Data: []byte("262144\n")},
	}
	c := New(Options{FS: fsys, Runner: missingRunner()})
	facts := c.Conntrack(context.Background())

	if !facts.Available || facts.Source != "procfs" {
		t.Fatalf("unexpected conntrack status: %+v", facts)
	}
	if facts.Count == nil || *facts.Count != 3 || facts.Max == nil || *facts.Max != 262144 {
		t.Fatalf("unexpected count/max: count=%v max=%v", facts.Count, facts.Max)
	}
	if len(facts.Items) != 3 {
		t.Fatalf("got %d conntrack items, want 3", len(facts.Items))
	}
	// Sorted descending by total bytes: IPv6 99000 > IPv4 tcp 10760 > IPv4 udp 420.
	if facts.Items[0].Family != "ipv6" || facts.Items[0].DstPort != 443 || facts.Items[0].BytesReply != 95000 {
		t.Fatalf("unexpected top conntrack item: %+v", facts.Items[0])
	}
	if facts.Items[1].Protocol != "tcp" || facts.Items[1].State != "ESTABLISHED" || !facts.Items[1].Assured {
		t.Fatalf("unexpected second conntrack item: %+v", facts.Items[1])
	}
	if facts.Items[2].Protocol != "udp" || facts.Items[2].DstPort != 53 {
		t.Fatalf("unexpected third conntrack item: %+v", facts.Items[2])
	}
}

func TestFirewallLogsParsing(t *testing.T) {
	jout := `1767181200.500000 vyos kernel: u32 classifier
1767181210.125000 vyos kernel: [ipv4-INP-filter-20-D]IN=eth0 OUT= MAC=00:11 SRC=198.51.100.23 DST=10.233.0.190 LEN=60 TOS=0x00 PROTO=TCP SPT=51422 DPT=22 WINDOW=64240 SYN
1767181225.750000 vyos kernel: [12345.678901] [WAN_IN-default-R] IN=eth0 OUT=eth1 SRC=203.0.113.99 DST=192.168.10.5 LEN=48 PROTO=TCP SPT=49821 DPT=3389
`
	runner := RunnerFunc(func(_ context.Context, exe string, _ []string, _ time.Duration) (CommandOutcome, error) {
		if exe == "/usr/bin/journalctl" {
			return okOutcome(jout)
		}
		return missingOutcome()
	})
	c := New(Options{Runner: runner, FS: fstest.MapFS{}})
	facts := c.FirewallLogs(context.Background())

	if !facts.Available || facts.Source != "journalctl" {
		t.Fatalf("unexpected fwlogs status: %+v", facts)
	}
	if len(facts.Items) != 2 {
		t.Fatalf("got %d fwlog items, want 2", len(facts.Items))
	}
	// Newest first.
	first := facts.Items[0]
	if first.Action != "reject" || first.Chain != "WAN_IN" || first.Rule != "default" || first.SrcIP != "203.0.113.99" || first.DstPort != 3389 {
		t.Fatalf("unexpected newest fwlog: %+v", first)
	}
	second := facts.Items[1]
	if second.Action != "drop" || second.Chain != "ipv4-INP-filter" || second.Rule != "20" || second.SrcIP != "198.51.100.23" || second.DstPort != 22 {
		t.Fatalf("unexpected second fwlog: %+v", second)
	}
}
