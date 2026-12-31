package hostfacts

import (
	"context"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"time"
)

// DefaultCommandTimeout bounds every external command run by a Collector.
const DefaultCommandTimeout = 3 * time.Second

// Fixed candidate locations for the only two external executables this
// package ever runs. Callers may override them through Options, but the
// defaults are absolute, fixed paths and are never built from request data.
var (
	// DefaultIPPaths are the candidate locations of iproute2's `ip`.
	DefaultIPPaths = []string{"/usr/sbin/ip", "/usr/bin/ip", "/sbin/ip", "/bin/ip"}
	// DefaultSystemctlPaths are the candidate locations of `systemctl`.
	DefaultSystemctlPaths = []string{"/usr/bin/systemctl", "/bin/systemctl"}
	// DefaultJournalctlPaths are the candidate locations of `journalctl`.
	DefaultJournalctlPaths = []string{"/usr/bin/journalctl", "/bin/journalctl"}
	// DefaultConntrackPaths are the candidate locations of `conntrack`.
	DefaultConntrackPaths = []string{"/usr/sbin/conntrack", "/usr/bin/conntrack", "/sbin/conntrack"}
	// DefaultLeaseFiles are VyOS's primary Kea memfile lease databases.
	DefaultLeaseFiles = []string{"/run/kea/kea-leases4.csv", "/run/kea/kea-leases6.csv"}
	// DefaultExtraLeaseFiles are additional VyOS 1.4/1.5 Kea and ISC DHCP
	// lease locations probed automatically when LeaseFiles is not overridden.
	DefaultExtraLeaseFiles = []string{
		"/config/dhcp/dhcp4-leases.csv",
		"/config/dhcp/dhcp6-leases.csv",
		"/config/dhcp/kea-leases4.csv",
		"/config/dhcp/kea-leases6.csv",
		"/var/lib/kea/kea-leases4.csv",
		"/var/lib/kea/kea-leases6.csv",
		"/config/dhcpd.leases",
		"/var/lib/dhcp/dhcpd.leases",
		"/var/lib/dhcp/dhcpd6.leases",
	}
	// DefaultServiceUnits are the systemd units observed when Options.ServiceUnits
	// is nil. Override with the units relevant to the host.
	DefaultServiceUnits = []string{
		"ssh.service",
		"kea-dhcp4-server.service",
		"kea-dhcp6-server.service",
		"pdns-recursor.service",
	}
)

// Options configures a Collector. The zero value is usable on Linux: fixed
// default paths, an ExecRunner, os.DirFS("/") for procfs/sysfs, real statfs
// and the wall clock. Every dependency is injectable for tests.
type Options struct {
	// Runner executes the fixed external commands. Default: ExecRunner{}.
	Runner Runner
	// FS is the filesystem root that procfs/sysfs/lease paths are resolved
	// against. Default: os.DirFS("/"). Tests use fstest.MapFS or os.DirFS on
	// fixtures.
	FS fs.FS
	// Now is the clock used for lease remaining time and Snapshot.CollectedAt.
	// Default: time.Now.
	Now func() time.Time
	// StatFS reports filesystem usage for "/" and "/config". Default: Linux
	// statfs(2); on other platforms disk usage stays nil (unknown).
	StatFS StatFSFunc
	// IPPaths overrides the candidate `ip` executables (absolute paths only).
	IPPaths []string
	// SystemctlPaths overrides the candidate `systemctl` executables.
	SystemctlPaths []string
	// JournalctlPaths overrides the candidate `journalctl` executables.
	JournalctlPaths []string
	// ConntrackPaths overrides the candidate `conntrack` executables.
	ConntrackPaths []string
	// LeaseFiles lists the Kea/ISC lease file candidates. nil selects
	// DefaultLeaseFiles + DefaultExtraLeaseFiles; a non-nil empty slice
	// disables lease collection.
	LeaseFiles []string
	// ServiceUnits lists systemd units to observe. nil selects
	// DefaultServiceUnits; a non-nil empty slice disables service probing.
	ServiceUnits []string
	// CommandTimeout bounds each external command. Default 3s, capped at 30s.
	CommandTimeout time.Duration
}

// Collector performs bounded, read-only host fact collection. It is safe for
// concurrent use as long as its Runner and FS are. The only mutable state is
// the CPU-delta baseline, guarded by cpuMu.
type Collector struct {
	runner         Runner
	fsys           fs.FS
	now            func() time.Time
	statFS         StatFSFunc
	timeout        time.Duration
	ipPaths         []string
	systemctlPaths  []string
	journalctlPaths []string
	conntrackPaths  []string
	leaseFiles      []string
	extraLeaseFiles []string
	serviceUnits    []string

	cpuMu   sync.Mutex
	cpuPrev *cpuSample
	cpuLast *float64
}

// New builds a Collector from opts, filling unset dependencies with safe
// defaults.
func New(opts Options) *Collector {
	c := &Collector{
		runner: opts.Runner,
		fsys:   opts.FS,
		now:    opts.Now,
		statFS: opts.StatFS,
	}
	if c.runner == nil {
		c.runner = ExecRunner{}
	}
	if c.fsys == nil {
		c.fsys = os.DirFS("/")
	}
	if c.now == nil {
		c.now = time.Now
	}
	if c.statFS == nil {
		c.statFS = systemStatFS
	}
	c.timeout = opts.CommandTimeout
	if c.timeout <= 0 {
		c.timeout = DefaultCommandTimeout
	}
	if c.timeout > 30*time.Second {
		c.timeout = 30 * time.Second
	}
	c.ipPaths = absoluteCandidates(opts.IPPaths, DefaultIPPaths)
	c.systemctlPaths = absoluteCandidates(opts.SystemctlPaths, DefaultSystemctlPaths)
	c.journalctlPaths = absoluteCandidates(opts.JournalctlPaths, DefaultJournalctlPaths)
	c.conntrackPaths = absoluteCandidates(opts.ConntrackPaths, DefaultConntrackPaths)
	if opts.LeaseFiles == nil {
		c.leaseFiles = append([]string(nil), DefaultLeaseFiles...)
		c.extraLeaseFiles = append([]string(nil), DefaultExtraLeaseFiles...)
	} else {
		// Copy while preserving a non-nil empty slice (which disables leases).
		c.leaseFiles = append(make([]string, 0, len(opts.LeaseFiles)), opts.LeaseFiles...)
	}
	if opts.ServiceUnits == nil {
		c.serviceUnits = append([]string(nil), DefaultServiceUnits...)
	} else {
		c.serviceUnits = append(make([]string, 0, len(opts.ServiceUnits)), opts.ServiceUnits...)
	}
	c.serviceUnits = validUnits(c.serviceUnits)
	return c
}

// Snapshot collects every section using one clock reading. Sections are
// independent: a failing source only marks its own section unavailable.
func (c *Collector) Snapshot(ctx context.Context) Snapshot {
	now := c.now()
	return Snapshot{
		CollectedAt: now,
		Interfaces:  c.Interfaces(ctx),
		Routes:      c.Routes(ctx),
		Health:      c.Health(ctx),
		Leases:      c.leasesAt(ctx, now),
		Neighbors:   c.Neighbors(ctx),
	}
}

// PrivilegedSnapshot collects read-only host facts that may require elevated
// host permissions (conntrack, kernel firewall logs, and DHCP lease files).
func (c *Collector) PrivilegedSnapshot(ctx context.Context) PrivilegedSnapshot {
	now := c.now()
	return PrivilegedSnapshot{
		CollectedAt:  now,
		Conntrack:    c.Conntrack(ctx),
		FirewallLogs: c.FirewallLogs(ctx),
		Leases:       c.leasesAt(ctx, now),
	}
}

// ComputeInterfaceRates derives average per-interface throughput from
// cumulative counters in two snapshots. Interfaces present in only one
// snapshot, without stats, or whose counters went backwards (reset) get nil
// rates. Non-positive elapsed time yields an empty slice.
func ComputeInterfaceRates(prev, cur Snapshot) []InterfaceRate {
	rates := []InterfaceRate{}
	elapsed := cur.CollectedAt.Sub(prev.CollectedAt).Seconds()
	if elapsed <= 0 {
		return rates
	}
	prevStats := make(map[string]*InterfaceStats, len(prev.Interfaces.Items))
	for i := range prev.Interfaces.Items {
		if item := &prev.Interfaces.Items[i]; item.Stats != nil {
			prevStats[item.Name] = item.Stats
		}
	}
	for i := range cur.Interfaces.Items {
		item := &cur.Interfaces.Items[i]
		if item.Stats == nil {
			continue
		}
		old, ok := prevStats[item.Name]
		if !ok {
			continue
		}
		rate := InterfaceRate{Name: item.Name, ElapsedSeconds: elapsed}
		rate.RxBytesPerSecond = counterRate(old.RxBytes, item.Stats.RxBytes, elapsed)
		rate.TxBytesPerSecond = counterRate(old.TxBytes, item.Stats.TxBytes, elapsed)
		rate.RxPacketsPerSecond = counterRate(old.RxPackets, item.Stats.RxPackets, elapsed)
		rate.TxPacketsPerSecond = counterRate(old.TxPackets, item.Stats.TxPackets, elapsed)
		if rate.RxBytesPerSecond == nil && rate.TxBytesPerSecond == nil &&
			rate.RxPacketsPerSecond == nil && rate.TxPacketsPerSecond == nil {
			continue
		}
		rates = append(rates, rate)
	}
	sort.Slice(rates, func(i, j int) bool { return rates[i].Name < rates[j].Name })
	return rates
}

func counterRate(prev, cur uint64, elapsed float64) *float64 {
	if cur < prev {
		return nil
	}
	value := float64(cur-prev) / elapsed
	return &value
}

// absoluteCandidates keeps absolute, clean, NUL-free paths; when none remain
// it falls back to the defaults so an invalid configuration cannot widen what
// gets executed.
func absoluteCandidates(configured, defaults []string) []string {
	out := make([]string, 0, len(configured))
	for _, candidate := range configured {
		if isAbsoluteCleanPath(candidate) {
			out = append(out, candidate)
		}
	}
	if len(out) == 0 {
		return append([]string(nil), defaults...)
	}
	return out
}

func isAbsoluteCleanPath(p string) bool {
	if p == "" || len(p) > 4096 || !strings.HasPrefix(p, "/") {
		return false
	}
	if strings.ContainsAny(p, "\x00\n\r") {
		return false
	}
	if path.Clean(p) != p || p == "/" {
		return false
	}
	for _, segment := range strings.Split(p[1:], "/") {
		if segment == ".." || segment == "." || segment == "" {
			return false
		}
	}
	return true
}

// validUnits accepts only systemd unit names that cannot be mistaken for
// options or shell syntax. Invalid entries are dropped.
func validUnits(units []string) []string {
	out := make([]string, 0, len(units))
	for _, unit := range units {
		if len(unit) == 0 || len(unit) > 128 {
			continue
		}
		ok := true
		for i, r := range unit {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			case r == '_' || r == '.' || r == '@' || r == ':' || r == '-':
				if i == 0 && r == '-' {
					ok = false
				}
			default:
				ok = false
			}
			if !ok {
				break
			}
		}
		if ok {
			out = append(out, unit)
		}
	}
	return out
}
