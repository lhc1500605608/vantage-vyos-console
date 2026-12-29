package hostfacts

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func leaseByAddress(t *testing.T, facts LeaseFacts, address string) *Lease {
	t.Helper()
	for i := range facts.Items {
		if facts.Items[i].Address == address {
			return &facts.Items[i]
		}
	}
	t.Fatalf("lease %q not found among %d items", address, len(facts.Items))
	return nil
}

func wantUint(t *testing.T, label string, got *uint64, want uint64) {
	t.Helper()
	if got == nil || *got != want {
		t.Errorf("%s = %v, want %d", label, got, want)
	}
}

func wantInt64(t *testing.T, label string, got *int64, want int64) {
	t.Helper()
	if got == nil || *got != want {
		t.Errorf("%s = %v, want %d", label, got, want)
	}
}

func wantInt(t *testing.T, label string, got *int, want int) {
	t.Helper()
	if got == nil || *got != want {
		t.Errorf("%s = %v, want %d", label, got, want)
	}
}

func wantNil(t *testing.T, label string, isNil bool) {
	t.Helper()
	if !isNil {
		t.Errorf("%s should be nil", label)
	}
}

func fixedClock() func() time.Time { return func() time.Time { return testNow } }

func TestLeasesFromFixture(t *testing.T) {
	c := New(Options{FS: fixtureFS(t), Now: fixedClock(), Runner: missingRunner()})
	facts := c.Leases(context.Background())

	if !facts.Available || facts.Truncated || len(facts.Errors) != 0 {
		t.Fatalf("unexpected status: %+v", facts.SectionStatus)
	}
	if len(facts.Items) != 13 {
		t.Fatalf("got %d leases, want 13 (9 v4 + 4 v6)", len(facts.Items))
	}
	v4Count, v6Count := 0, 0
	for _, lease := range facts.Items {
		switch lease.Family {
		case "ipv4":
			v4Count++
		case "ipv6":
			v6Count++
		default:
			t.Fatalf("lease has unexpected family %q: %+v", lease.Family, lease)
		}
		if lease.State == "" || lease.Source == "" || lease.Address == "" {
			t.Fatalf("lease missing required fields: %+v", lease)
		}
	}
	if v4Count != 9 || v6Count != 4 {
		t.Fatalf("v4=%d v6=%d, want 9 and 4", v4Count, v6Count)
	}
	// Deterministic ordering: IPv4 numeric ascending, then IPv6.
	wantOrder := []string{
		"192.168.10.101", "192.168.10.102", "192.168.10.103", "192.168.10.104",
		"192.168.10.105", "192.168.10.106", "192.168.10.108", "192.168.10.109", "192.168.10.111",
		"2400:bbbb::1001", "2400:bbbb::1002", "2400:bbbb::1003", "fd7a:115c:a1e0::5001",
	}
	for i, want := range wantOrder {
		if facts.Items[i].Address != want {
			t.Fatalf("items[%d].Address = %q, want %q", i, facts.Items[i].Address, want)
		}
	}

	l := leaseByAddress(t, facts, "192.168.10.101")
	if l.Family != "ipv4" || l.HWAddr != "aa:bb:cc:dd:ee:01" || l.ClientID != "" || l.DUID != "" || l.Hostname != "laptop-chen" {
		t.Fatalf("101 identity unexpected: %+v", l)
	}
	if l.State != LeaseStateActive || l.StateCode == nil || *l.StateCode != 0 {
		t.Fatalf("101 state unexpected: %+v", l)
	}
	wantUint(t, "101 valid_lifetime", l.ValidLifetimeSeconds, 3600)
	wantInt64(t, "101 cltt", l.Cltt, 1759999990)
	wantInt64(t, "101 expire", l.Expire, 1760003600)
	wantInt64(t, "101 expiresAt(ms)", l.ExpiresAt, 1760003600000)
	wantInt64(t, "101 remaining", l.RemainingSeconds, 3600)
	if l.SubnetID != "1" || l.PoolID != "0" || l.Source != "/run/kea/kea-leases4.csv" {
		t.Fatalf("101 source/pool unexpected: %+v", l)
	}

	// Quoted fields with commas, uppercase MAC and a client-id all survive.
	l = leaseByAddress(t, facts, "192.168.10.102")
	if l.HWAddr != "aa:bb:cc:dd:ee:02" || l.ClientID != "01020304050607" || l.Hostname != "desktop,office" {
		t.Fatalf("102 quoting/normalization unexpected: %+v", l)
	}
	wantInt64(t, "102 cltt", l.Cltt, 1759992800)
	wantInt64(t, "102 remaining", l.RemainingSeconds, 7200)
	wantUint(t, "102 valid_lifetime", l.ValidLifetimeSeconds, 7200)

	// Active state but already past expiry: remaining is negative, not clamped.
	l = leaseByAddress(t, facts, "192.168.10.103")
	if l.State != LeaseStateActive {
		t.Fatalf("103 state = %q, want active (Kea has not reclaimed it)", l.State)
	}
	wantInt64(t, "103 remaining", l.RemainingSeconds, -1000)
	wantInt64(t, "103 expiresAt(ms)", l.ExpiresAt, 1759999000000)

	// Declined lease.
	l = leaseByAddress(t, facts, "192.168.10.104")
	if l.State != LeaseStateDeclined || l.StateCode == nil || *l.StateCode != 1 {
		t.Fatalf("104 state unexpected: %+v", l)
	}
	wantInt64(t, "104 remaining", l.RemainingSeconds, 5000)

	// Bare hex MAC and infinite lease (expire=0 -> no expiry, no remaining).
	l = leaseByAddress(t, facts, "192.168.10.105")
	if l.HWAddr != "aa:bb:cc:dd:ee:05" {
		t.Fatalf("105 bare-hex MAC not normalized: %+v", l)
	}
	if l.Expire == nil || *l.Expire != 0 {
		t.Fatalf("105 expire = %v, want pointer to 0", l.Expire)
	}
	wantNil(t, "105 expiresAt", l.ExpiresAt == nil)
	wantNil(t, "105 remaining", l.RemainingSeconds == nil)
	wantUint(t, "105 valid_lifetime", l.ValidLifetimeSeconds, 86400)

	// Expired-reclaimed lease with empty hwaddr.
	l = leaseByAddress(t, facts, "192.168.10.106")
	if l.State != LeaseStateExpired || l.StateCode == nil || *l.StateCode != 2 || l.HWAddr != "" {
		t.Fatalf("106 unexpected: %+v", l)
	}
	wantInt64(t, "106 remaining", l.RemainingSeconds, 6000)

	// Unparseable lifetime/expire stay nil; the rest of the row is kept.
	l = leaseByAddress(t, facts, "192.168.10.108")
	if l.Hostname != "bad-lifetime" || l.State != LeaseStateActive {
		t.Fatalf("108 unexpected: %+v", l)
	}
	wantNil(t, "108 valid_lifetime", l.ValidLifetimeSeconds == nil)
	wantNil(t, "108 expire", l.Expire == nil)
	wantNil(t, "108 expiresAt", l.ExpiresAt == nil)
	wantNil(t, "108 remaining", l.RemainingSeconds == nil)
	wantInt64(t, "108 cltt", l.Cltt, 1759999990)

	// Unknown numeric state is preserved in StateCode.
	l = leaseByAddress(t, facts, "192.168.10.109")
	if l.State != LeaseStateUnknown {
		t.Fatalf("109 state = %q, want unknown", l.State)
	}
	wantInt(t, "109 stateCode", l.StateCode, 7)
	wantInt64(t, "109 remaining", l.RemainingSeconds, 3600)

	// Short row (only address,hwaddr): trailing columns default empty, state
	// defaults to Kea's implicit 0 (active).
	l = leaseByAddress(t, facts, "192.168.10.111")
	if l.HWAddr != "aa:bb:cc:dd:ee:11" || l.Hostname != "" || l.State != LeaseStateActive {
		t.Fatalf("111 short row unexpected: %+v", l)
	}
	wantInt(t, "111 stateCode", l.StateCode, 0)
	wantNil(t, "111 valid_lifetime", l.ValidLifetimeSeconds == nil)
	wantNil(t, "111 expire", l.Expire == nil)

	// Malformed rows are skipped entirely.
	for _, lease := range facts.Items {
		if lease.Hostname == "malformed" || lease.Hostname == "too-many-cols" {
			t.Fatalf("malformed row leaked into results: %+v", lease)
		}
	}

	// IPv6: different column order, duid, canonical address.
	l = leaseByAddress(t, facts, "2400:bbbb::1001")
	if l.Family != "ipv6" || l.DUID != "aabbccddeeff001122334455" || l.HWAddr != "aa:bb:cc:dd:ee:21" || l.Hostname != "thinkpad-x1" || l.ClientID != "" {
		t.Fatalf("v6 1001 identity unexpected: %+v", l)
	}
	if l.State != LeaseStateActive || l.Source != "/run/kea/kea-leases6.csv" || l.SubnetID != "2" {
		t.Fatalf("v6 1001 fields unexpected: %+v", l)
	}
	wantInt64(t, "v6 1001 cltt", l.Cltt, 1759999990)
	wantInt64(t, "v6 1001 remaining", l.RemainingSeconds, 3600)
	wantInt64(t, "v6 1001 expiresAt(ms)", l.ExpiresAt, 1760003600000)

	l = leaseByAddress(t, facts, "2400:bbbb::1002")
	if l.Hostname != "nas-backup" || l.DUID != "aabbccddeeff00112233445566" {
		t.Fatalf("v6 1002 unexpected: %+v", l)
	}
	wantInt64(t, "v6 1002 remaining", l.RemainingSeconds, 7200)

	// Expiry exactly at the collection instant -> remaining 0, kept as declined.
	l = leaseByAddress(t, facts, "2400:bbbb::1003")
	if l.State != LeaseStateDeclined || l.HWAddr != "" {
		t.Fatalf("v6 1003 unexpected: %+v", l)
	}
	wantInt64(t, "v6 1003 remaining", l.RemainingSeconds, 0)

	// Infinite IPv6 lease.
	l = leaseByAddress(t, facts, "fd7a:115c:a1e0::5001")
	if l.DUID != "duid-external" || l.Hostname != "ts-node" || l.Expire == nil || *l.Expire != 0 {
		t.Fatalf("v6 5001 unexpected: %+v", l)
	}
	wantNil(t, "v6 5001 expiresAt", l.ExpiresAt == nil)
	wantNil(t, "v6 5001 remaining", l.RemainingSeconds == nil)
}

func TestLeasesHeaderVariants(t *testing.T) {
	// Hyphenated column names, reordered columns, no state and no cltt column.
	content := "client-id,address,valid-lifetime,hwaddr,expire\n" +
		"0a0b0c,10.0.0.5,1800,aabbccddeeff,1760001800\n"
	fsys := fstest.MapFS{"run/kea/kea-leases4.csv": {Data: []byte(content)}}
	c := New(Options{FS: fsys, Now: fixedClock(), LeaseFiles: []string{"/run/kea/kea-leases4.csv"}})
	facts := c.Leases(context.Background())
	if !facts.Available || len(facts.Errors) != 0 || len(facts.Items) != 1 {
		t.Fatalf("unexpected facts: %+v", facts)
	}
	l := facts.Items[0]
	if l.Address != "10.0.0.5" || l.ClientID != "0a0b0c" || l.HWAddr != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("variant lease unexpected: %+v", l)
	}
	wantUint(t, "variant valid_lifetime", l.ValidLifetimeSeconds, 1800)
	// No state column: Kea's implicit default state 0 means active.
	if l.State != LeaseStateActive {
		t.Fatalf("missing state column: got %q, want active", l.State)
	}
	wantInt(t, "variant stateCode", l.StateCode, 0)
	// No cltt column: nil.
	wantNil(t, "variant cltt", l.Cltt == nil)
	wantInt64(t, "variant remaining", l.RemainingSeconds, 1800)
}

func TestLeasesMissingFiles(t *testing.T) {
	c := New(Options{FS: fstest.MapFS{}, Now: fixedClock()})
	facts := c.Leases(context.Background())
	if facts.Available || facts.Truncated {
		t.Fatalf("missing files must be unavailable: %+v", facts.SectionStatus)
	}
	if len(facts.Errors) != 2 {
		t.Fatalf("errors = %v, want one per default candidate", facts.Errors)
	}
	for i, path := range DefaultLeaseFiles {
		if !strings.HasPrefix(facts.Errors[i], path+": ") || !strings.Contains(facts.Errors[i], "not found") {
			t.Errorf("error[%d] = %q, want mention of missing %s", i, facts.Errors[i], path)
		}
	}
	if facts.Items == nil || len(facts.Items) != 0 {
		t.Fatalf("items = %#v, want empty non-nil", facts.Items)
	}
}

func TestLeasesDisabled(t *testing.T) {
	c := New(Options{FS: fixtureFS(t), LeaseFiles: []string{}})
	facts := c.Leases(context.Background())
	if facts.Available || len(facts.Errors) != 0 || len(facts.Items) != 0 || facts.Items == nil {
		t.Fatalf("disabled leases should be unavailable with no errors: %+v", facts)
	}
}

func TestLeasesInvalidConfiguredPaths(t *testing.T) {
	bad := []string{"relative/kea.csv", "/run/../kea.csv", "/run//kea.csv", "/", "/run/kea/a\x00.csv", "/run/kea/a\n.csv"}
	c := New(Options{FS: fixtureFS(t), LeaseFiles: bad})
	facts := c.Leases(context.Background())
	if facts.Available || len(facts.Errors) != len(bad) || len(facts.Items) != 0 {
		t.Fatalf("invalid paths must be rejected: errors=%d items=%d status=%+v", len(facts.Errors), len(facts.Items), facts.SectionStatus)
	}
	for _, msg := range facts.Errors {
		if !strings.Contains(msg, "invalid absolute path") {
			t.Errorf("unexpected error %q", msg)
		}
	}
}

func TestLeasesCustomPath(t *testing.T) {
	content := "address,hwaddr,valid_lifetime,expire\n10.1.2.3,aa:bb:cc:dd:ee:01,60,1760000060\n"
	fsys := fstest.MapFS{"var/lib/kea/custom.csv": {Data: []byte(content)}}
	c := New(Options{FS: fsys, Now: fixedClock(), LeaseFiles: []string{"/var/lib/kea/custom.csv"}})
	facts := c.Leases(context.Background())
	if !facts.Available || len(facts.Items) != 1 {
		t.Fatalf("custom lease path not used: %+v", facts)
	}
	l := facts.Items[0]
	if l.Source != "/var/lib/kea/custom.csv" || l.Address != "10.1.2.3" {
		t.Fatalf("custom lease unexpected: %+v", l)
	}
	wantInt64(t, "custom remaining", l.RemainingSeconds, 60)
}

func TestLeasesEmptyAndMalformedFiles(t *testing.T) {
	t.Run("empty file", func(t *testing.T) {
		fsys := fstest.MapFS{"run/kea/kea-leases4.csv": {Data: []byte("")}}
		facts := New(Options{FS: fsys, LeaseFiles: []string{"/run/kea/kea-leases4.csv"}}).Leases(context.Background())
		if facts.Available || len(facts.Errors) != 1 || !strings.Contains(facts.Errors[0], "empty lease file") {
			t.Fatalf("unexpected facts: %+v", facts)
		}
	})
	t.Run("header only", func(t *testing.T) {
		fsys := fstest.MapFS{"run/kea/kea-leases4.csv": {Data: []byte("address,hwaddr,valid_lifetime,expire\n")}}
		facts := New(Options{FS: fsys, LeaseFiles: []string{"/run/kea/kea-leases4.csv"}}).Leases(context.Background())
		if !facts.Available || len(facts.Errors) != 0 || facts.Items == nil || len(facts.Items) != 0 {
			t.Fatalf("header-only file should be available with zero leases: %+v", facts)
		}
	})
	t.Run("header without address", func(t *testing.T) {
		fsys := fstest.MapFS{"run/kea/kea-leases4.csv": {Data: []byte("ip,hwaddr\n10.0.0.1,aa:bb:cc:dd:ee:01\n")}}
		facts := New(Options{FS: fsys, LeaseFiles: []string{"/run/kea/kea-leases4.csv"}}).Leases(context.Background())
		if facts.Available || len(facts.Errors) != 1 || !strings.Contains(facts.Errors[0], "missing 'address' column") {
			t.Fatalf("unexpected facts: %+v", facts)
		}
	})
	t.Run("garbage without header", func(t *testing.T) {
		fsys := fstest.MapFS{"run/kea/kea-leases4.csv": {Data: []byte("this is not\na csv lease file\n")}}
		facts := New(Options{FS: fsys, LeaseFiles: []string{"/run/kea/kea-leases4.csv"}}).Leases(context.Background())
		if facts.Available || len(facts.Errors) != 1 || !strings.Contains(facts.Errors[0], "missing 'address' column") {
			t.Fatalf("unexpected facts: %+v", facts)
		}
	})
	t.Run("directory instead of file", func(t *testing.T) {
		fsys := osDirFSWithDir(t)
		facts := New(Options{FS: fsys, LeaseFiles: []string{"/run/kea/kea-leases4.csv"}}).Leases(context.Background())
		if facts.Available || len(facts.Errors) != 1 || !strings.Contains(facts.Errors[0], "directory") {
			t.Fatalf("unexpected facts: %+v", facts)
		}
	})
}

func osDirFSWithDir(t *testing.T) fstest.MapFS {
	t.Helper()
	// fstest.MapFS cannot express an empty directory, but it does synthesize
	// parent directories: a file below the "lease file" makes it a directory.
	return fstest.MapFS{"run/kea/kea-leases4.csv/child": {Data: []byte("x")}}
}

func TestLeasesCRLFAndBOM(t *testing.T) {
	content := "\ufeffaddress,hwaddr,valid_lifetime,expire,hostname\r\n10.0.0.9,aa:bb:cc:dd:ee:09,60,1760000060,crlf-host\r\n\r\n"
	fsys := fstest.MapFS{"run/kea/kea-leases4.csv": {Data: []byte(content)}}
	facts := New(Options{FS: fsys, Now: fixedClock(), LeaseFiles: []string{"/run/kea/kea-leases4.csv"}}).Leases(context.Background())
	if !facts.Available || len(facts.Items) != 1 {
		t.Fatalf("CRLF/BOM content not parsed: %+v", facts)
	}
	l := facts.Items[0]
	if l.Address != "10.0.0.9" || l.Hostname != "crlf-host" || l.HWAddr != "aa:bb:cc:dd:ee:09" {
		t.Fatalf("CRLF/BOM lease unexpected: %+v", l)
	}
	wantInt64(t, "crlf remaining", l.RemainingSeconds, 60)
}

func TestLeasesRowEdgeCases(t *testing.T) {
	content := "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,hostname,state,cltt\n" +
		"10.0.0.1,aa:bb:cc:dd:ee:01,,3600,9223372036854775807,1,huge-expire,0,100\n" +
		"10.0.0.2,aa:bb:cc:dd:ee:02,,3600,1760003600,1,bad-state-text,notanumber,100\n" +
		"10.0.0.3,aa:bb:cc:dd:ee:03,,3600,1760003600,1,empty-state,,100\n" +
		"10.0.0.4,aa:bb:cc:dd:ee:04,,3600,1760003600,1,empty-hwaddr,,100\n"
	content = strings.Replace(content, "10.0.0.4,aa:bb:cc:dd:ee:04,", "10.0.0.4,,", 1)
	fsys := fstest.MapFS{"run/kea/kea-leases4.csv": {Data: []byte(content)}}
	facts := New(Options{FS: fsys, Now: fixedClock(), LeaseFiles: []string{"/run/kea/kea-leases4.csv"}}).Leases(context.Background())
	if !facts.Available || len(facts.Items) != 4 {
		t.Fatalf("unexpected facts: %+v", facts)
	}
	l := leaseByAddress(t, facts, "10.0.0.1")
	wantInt64(t, "huge expire", l.Expire, 9223372036854775807)
	wantInt64(t, "huge remaining", l.RemainingSeconds, 9223372036854775807-1760000000)
	wantNil(t, "huge expiresAt (ms would overflow)", l.ExpiresAt == nil)

	l = leaseByAddress(t, facts, "10.0.0.2")
	if l.State != LeaseStateUnknown || l.Hostname != "bad-state-text" {
		t.Fatalf("non-numeric state unexpected: %+v", l)
	}
	wantNil(t, "non-numeric stateCode", l.StateCode == nil)

	l = leaseByAddress(t, facts, "10.0.0.3")
	if l.State != LeaseStateActive || l.StateCode == nil || *l.StateCode != 0 {
		t.Fatalf("empty state field should default to active: %+v", l)
	}

	l = leaseByAddress(t, facts, "10.0.0.4")
	if l.HWAddr != "" {
		t.Fatalf("empty hwaddr unexpected: %+v", l)
	}
}

func TestLeasesCapCount(t *testing.T) {
	var b strings.Builder
	b.WriteString("address,hwaddr,valid_lifetime,expire,subnet_id,state\n")
	for i := 0; i < MaxLeases+100; i++ {
		fmt.Fprintf(&b, "10.%d.%d.%d,aa:bb:cc:dd:ee:01,3600,1760003600,1,0\n", i/65536, (i/256)%256, i%256)
	}
	fsys := fstest.MapFS{"run/kea/kea-leases4.csv": {Data: []byte(b.String())}}
	facts := New(Options{FS: fsys, Now: fixedClock(), LeaseFiles: []string{"/run/kea/kea-leases4.csv"}}).Leases(context.Background())
	if !facts.Available || !facts.Truncated || len(facts.Items) != MaxLeases {
		t.Fatalf("available=%v truncated=%v len=%d, want true/true/%d", facts.Available, facts.Truncated, len(facts.Items), MaxLeases)
	}
}

func TestLeasesFileSizeLimitDropsPartialRow(t *testing.T) {
	var b strings.Builder
	b.WriteString("address,hwaddr,valid_lifetime,expire,subnet_id,state\n")
	row := 0
	for b.Len() <= MaxLeaseFileBytes+2048 {
		row++
		fmt.Fprintf(&b, "10.%d.%d.%d,aa:bb:cc:dd:ee:01,3600,1760003600,1,0\n", row/65536, (row/256)%256, row%256)
	}
	// A final row without a newline that straddles the byte limit.
	b.WriteString("10.9.9.1,aa:bb:cc:dd:ee:01,3600,1760003600,1,0")
	fsys := fstest.MapFS{"run/kea/kea-leases4.csv": {Data: []byte(b.String())}}
	facts := New(Options{FS: fsys, Now: fixedClock(), LeaseFiles: []string{"/run/kea/kea-leases4.csv"}}).Leases(context.Background())
	if !facts.Available || !facts.Truncated {
		t.Fatalf("oversized lease file should be available but truncated: %+v", facts.SectionStatus)
	}
	if len(facts.Items) == 0 || len(facts.Items) > MaxLeases {
		t.Fatalf("unexpected lease count %d", len(facts.Items))
	}
	if len(facts.Errors) != 0 {
		t.Fatalf("truncation should not be reported as a parse error: %v", facts.Errors)
	}
	for _, lease := range facts.Items {
		if lease.Address == "10.9.9.1" {
			t.Fatalf("partial trailing row beyond the read limit must not be parsed: %+v", lease)
		}
		if lease.Family != "ipv4" || lease.HWAddr != "aa:bb:cc:dd:ee:01" {
			t.Fatalf("unexpected lease from truncated file: %+v", lease)
		}
	}
}

func TestLeasesLongLineSkipped(t *testing.T) {
	long := "10.0.0.66,aa:bb:cc:dd:ee:66,3600,1760003600,1,0," + strings.Repeat("x", 40<<10)
	content := "address,hwaddr,valid_lifetime,expire,subnet_id,state\n" +
		long + "\n" +
		"10.0.0.67,aa:bb:cc:dd:ee:67,3600,1760003600,1,0\n"
	fsys := fstest.MapFS{"run/kea/kea-leases4.csv": {Data: []byte(content)}}
	facts := New(Options{FS: fsys, Now: fixedClock(), LeaseFiles: []string{"/run/kea/kea-leases4.csv"}}).Leases(context.Background())
	if !facts.Available || len(facts.Errors) != 0 || len(facts.Items) != 1 {
		t.Fatalf("unexpected facts: %+v", facts)
	}
	if facts.Items[0].Address != "10.0.0.67" {
		t.Fatalf("long line was not skipped: %+v", facts.Items[0])
	}
}
