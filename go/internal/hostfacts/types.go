package hostfacts

import "time"

// Limit constants keep every collection bounded. They are deliberately
// generous for a router-sized host while staying small enough for an API
// request to handle safely.
const (
	// MaxCommandOutputBytes caps stdout captured from one external command.
	MaxCommandOutputBytes = 4 << 20
	// MaxProcFileBytes caps text read from a single procfs/sysfs file.
	MaxProcFileBytes = 1 << 20
	// MaxInterfaces caps the number of interfaces returned.
	MaxInterfaces = 512
	// MaxRoutes caps the number of kernel routes returned (both families).
	MaxRoutes = 1024
	// MaxNeighbors caps the number of ARP/neighbour entries returned.
	MaxNeighbors = 2048
	// MaxLeaseFileBytes caps how many bytes are read from one Kea lease file.
	MaxLeaseFileBytes = 4 << 20
	// MaxLeases caps the number of leases returned (all files combined).
	MaxLeases = 8192
	// MaxConntrackBytes caps text read from /proc/net/nf_conntrack.
	MaxConntrackBytes = 4 << 20
	// MaxConntrackEntries caps the number of active conntrack sessions returned.
	MaxConntrackEntries = 500
	// MaxFirewallLogEntries caps the number of parsed kernel firewall log entries.
	MaxFirewallLogEntries = 200
	// MaxTemperatureSensors caps how many thermal/hwmon readings are returned.
	MaxTemperatureSensors = 64
	// MaxEDACControllers caps how many EDAC memory controllers are inspected.
	MaxEDACControllers = 32
)

// SectionStatus is embedded in every fact section. It distinguishes "the
// source was read and simply had no entries" (Available true, empty Items) from
// "the source could not be read" (Available false, Errors explains why).
type SectionStatus struct {
	Available bool     `json:"available"`
	Truncated bool     `json:"truncated,omitempty"`
	Errors    []string `json:"errors,omitempty"`
}

// ---------------------------------------------------------------------------
// Interfaces
// ---------------------------------------------------------------------------

// InterfaceAddress is one kernel address assigned to an interface as reported
// by `ip -j addr show` (addr_info entries).
type InterfaceAddress struct {
	// Family is "ipv4" or "ipv6".
	Family string `json:"family"`
	// CIDR is Local with PrefixLen appended (for example "192.168.10.1/24").
	CIDR string `json:"cidr"`
	// Local is the canonical textual address.
	Local string `json:"local"`
	// PrefixLen is the prefix length; nil when the kernel output omitted it.
	PrefixLen *int `json:"prefixLen,omitempty"`
	// Peer is the point-to-point peer address (PPPoE / tunnels), if any.
	Peer string `json:"peer,omitempty"`
	// Broadcast / Anycast are the kernel-reported broadcast/anycast addresses.
	Broadcast string `json:"broadcast,omitempty"`
	Anycast   string `json:"anycast,omitempty"`
	Scope     string `json:"scope,omitempty"`
	Label     string `json:"label,omitempty"`
	// Dynamic is true for addresses learned dynamically (DHCP, PPPoE, SLAAC,
	// IPv6 privacy extensions) as flagged by the kernel.
	Dynamic     bool `json:"dynamic"`
	Deprecated  bool `json:"deprecated,omitempty"`
	Tentative   bool `json:"tentative,omitempty"`
	DadFailed   bool `json:"dadFailed,omitempty"`
	MngTmpAddr  bool `json:"mngTmpAddr,omitempty"`
	NoPrefixRte bool `json:"noPrefixRoute,omitempty"`
	// ValidLifeTimeSeconds / PreferredLifeTimeSeconds are kernel lifetimes
	// (4294967295 means forever in iproute2 output).
	ValidLifeTimeSeconds     *uint64 `json:"validLifeTimeSeconds,omitempty"`
	PreferredLifeTimeSeconds *uint64 `json:"preferredLifeTimeSeconds,omitempty"`
}

// InterfaceStats are cumulative kernel counters (monotonic until wrap/reset).
// They are not rates; use ComputeInterfaceRates with two snapshots, or let the
// upper layer derive rates offline.
type InterfaceStats struct {
	RxBytes      uint64 `json:"rxBytes"`
	RxPackets    uint64 `json:"rxPackets"`
	RxErrors     uint64 `json:"rxErrors"`
	RxDropped    uint64 `json:"rxDropped"`
	RxOverrun    uint64 `json:"rxOverrun"`
	RxMulticast  uint64 `json:"rxMulticast"`
	TxBytes      uint64 `json:"txBytes"`
	TxPackets    uint64 `json:"txPackets"`
	TxErrors     uint64 `json:"txErrors"`
	TxDropped    uint64 `json:"txDropped"`
	TxOverrun    uint64 `json:"txOverrun"`
	TxCarrier    uint64 `json:"txCarrier"`
	TxCollisions uint64 `json:"txCollisions"`
}

// Interface is the runtime state of one network interface. It comes from the
// kernel (`ip -d -s -j addr show`), never from VyOS configuration.
type Interface struct {
	IfIndex int    `json:"ifIndex"`
	Name    string `json:"name"`
	// MAC is the link-layer address as reported by the kernel (lower-case).
	MAC string `json:"mac,omitempty"`
	// Master is the bridge/bond this interface is enslaved to, if any.
	Master   string `json:"master,omitempty"`
	LinkType string `json:"linkType,omitempty"`
	// Kind is the linkinfo kind when reported: bridge, veth, wireguard, tun,
	// vlan, bond, ppp, ... (empty when iproute2 did not report one).
	Kind string `json:"kind,omitempty"`
	// Flags are the raw kernel flags (UP, LOWER_UP, BROADCAST, ...).
	Flags []string `json:"flags,omitempty"`
	// AdminUp is true when the UP flag (administrative state) is set.
	AdminUp bool `json:"adminUp"`
	// OperState is the raw kernel operstate: UP, DOWN, UNKNOWN, DORMANT,
	// LOWERLAYERDOWN, NOTPRESENT or TESTING.
	OperState string `json:"operState,omitempty"`
	// Carrier is the physical/logical link carrier. It is taken from the
	// `carrier` field when `ip -d` reports it, otherwise from
	// /sys/class/net/<name>/carrier. nil means the kernel did not tell us.
	Carrier *bool `json:"carrier,omitempty"`
	// LowerUp is the LOWER_UP flag; nil when flags were not reported.
	LowerUp *bool `json:"lowerUp,omitempty"`
	// Up is the best-effort "link is actually up" answer: Carrier if known,
	// else LowerUp if known, else OperState (UP => true, DOWN/LOWERLAYERDOWN
	// => false). nil when none of those are known (e.g. operstate UNKNOWN on a
	// tunnel without carrier data).
	Up  *bool `json:"up,omitempty"`
	MTU *int  `json:"mtu,omitempty"`
	// Addresses holds IPv4 and IPv6 addresses including dynamic ones; never nil.
	Addresses []InterfaceAddress `json:"addresses"`
	// Stats is nil when the kernel output had no rx/tx counters.
	Stats *InterfaceStats `json:"stats,omitempty"`
}

// InterfaceFacts is the "live interfaces" section.
type InterfaceFacts struct {
	SectionStatus
	Items []Interface `json:"items"`
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

// RouteOrigin classifies how a kernel route was learned.
type RouteOrigin string

const (
	// RouteOriginConnected is a directly attached prefix installed by the
	// kernel (protocol kernel, unicast, no gateway, not in table local).
	RouteOriginConnected RouteOrigin = "connected"
	// RouteOriginStatic is a statically configured route (protocol static/boot).
	RouteOriginStatic RouteOrigin = "static"
	// RouteOriginDynamic is a route learned at runtime (protocol dhcp, ra,
	// zebra, bgp, ospf, ...).
	RouteOriginDynamic RouteOrigin = "dynamic"
	// RouteOriginKernel is another kernel-installed entry such as local,
	// broadcast, unreachable or blackhole routes (table local included).
	RouteOriginKernel RouteOrigin = "kernel"
	// RouteOriginOther is anything the kernel reported with another protocol.
	RouteOriginOther RouteOrigin = "other"
)

// RouteNexthop is one member of a multipath route (nexthops[]).
type RouteNexthop struct {
	Via    string   `json:"via,omitempty"`
	Dev    string   `json:"dev,omitempty"`
	Weight int      `json:"weight,omitempty"`
	Flags  []string `json:"flags,omitempty"`
}

// Route is one entry of the actual kernel routing table. IPv4 and IPv6 routes
// share the type and differ only in Family ("ipv4" / "ipv6").
type Route struct {
	Family string `json:"family"`
	// Table is the kernel table: "main" when iproute2 omitted it (main table),
	// otherwise "local", "default" or a name/number from rt_tables.
	Table string `json:"table"`
	// Destination is the kernel destination ("default", "10.0.0.0/8",
	// "fe80::/64", ...).
	Destination string `json:"destination"`
	// Default is true when Destination is the default route for the family.
	Default bool `json:"default"`
	// Type is the route type: "unicast" (default), "local", "broadcast",
	// "unreachable", "blackhole", "prohibit", "throw", "anycast", ...
	Type string `json:"type"`
	// Protocol is the raw kernel protocol: kernel, static, boot, dhcp, ra,
	// zebra, bgp, ospf, ... (empty when not reported).
	Protocol string      `json:"protocol"`
	Origin   RouteOrigin `json:"origin"`
	Scope    string      `json:"scope,omitempty"`
	// Dev is the output interface.
	Dev string `json:"dev,omitempty"`
	// Via is the gateway ("via") address.
	Via     string `json:"via,omitempty"`
	PrefSrc string `json:"prefSrc,omitempty"`
	Metric  *int   `json:"metric,omitempty"`
	Pref    string `json:"pref,omitempty"`
	// ExpiresSeconds is the remaining validity for expiring routes (IPv6 RA).
	ExpiresSeconds *int64   `json:"expiresSeconds,omitempty"`
	MTU            *int     `json:"mtu,omitempty"`
	Flags          []string `json:"flags,omitempty"`
	// Nexthops is populated for multipath routes; Via/Dev then stay empty.
	Nexthops []RouteNexthop `json:"nexthops,omitempty"`
}

// RouteFacts is the "kernel routes" section.
type RouteFacts struct {
	SectionStatus
	Items []Route `json:"items"`
}

// ---------------------------------------------------------------------------
// Neighbours (ARP / NDP)
// ---------------------------------------------------------------------------

// Neighbor is one ARP/NDP cache entry, used for endpoint discovery and
// deduplication against DHCP leases.
type Neighbor struct {
	// IP is the canonical textual address.
	IP string `json:"ip"`
	// Family is "ipv4" or "ipv6".
	Family string `json:"family"`
	// MAC is the normalized lower-case colon-separated link-layer address;
	// empty when the kernel has no resolved L2 address.
	MAC string `json:"mac,omitempty"`
	Dev string `json:"dev,omitempty"`
	// State is the primary reachability state. From `ip neigh` it is the
	// kernel NUD state (REACHABLE, STALE, DELAY, PROBE, PERMANENT, NOARP,
	// FAILED, INCOMPLETE). From the /proc/net/arp fallback it is COMPLETE or
	// INCOMPLETE, because procfs does not expose the NUD state.
	State string `json:"state"`
	// States lists every state token the kernel reported (ip neigh only).
	States []string `json:"states,omitempty"`
	Router bool     `json:"router,omitempty"`
	Proxy  bool     `json:"proxy,omitempty"`
	// Source is "ip" or "proc".
	Source string `json:"source"`
}

// NeighborFacts is the "neighbours" section.
type NeighborFacts struct {
	SectionStatus
	// Source is "ip" when `ip -j neigh show` produced the entries, "proc" when
	// the /proc/net/arp fallback was used, and empty when neither worked.
	Source string     `json:"source,omitempty"`
	Items  []Neighbor `json:"items"`
}

// ---------------------------------------------------------------------------
// DHCP leases
// ---------------------------------------------------------------------------

// Lease states normalized from the Kea numeric state column.
const (
	LeaseStateActive   = "active"   // Kea state 0 (default)
	LeaseStateDeclined = "declined" // Kea state 1
	LeaseStateExpired  = "expired"  // Kea state 2 (expired-reclaimed)
	LeaseStateUnknown  = "unknown"
)

// Lease is one row of a Kea memfile CSV lease database (kea-leases4.csv /
// kea-leases6.csv). Timestamps are Unix epoch seconds; convenience fields in
// milliseconds/remaining seconds are computed against the collector clock.
type Lease struct {
	Address string `json:"address"`
	Family  string `json:"family"`
	// HWAddr is normalized to lower-case colon-separated MAC form when it
	// parses as a MAC; otherwise the raw CSV value is preserved.
	HWAddr string `json:"hwaddr,omitempty"`
	// ClientID / DUID are the raw identifier strings stored by Kea (hex).
	ClientID string `json:"clientId,omitempty"`
	DUID     string `json:"duid,omitempty"`
	Hostname string `json:"hostname,omitempty"`
	// State is active/declined/expired/unknown; StateCode keeps the raw number.
	State     string `json:"state"`
	StateCode *int   `json:"stateCode,omitempty"`
	// ValidLifetimeSeconds is the configured lease lifetime in seconds.
	ValidLifetimeSeconds *uint64 `json:"validLifetimeSeconds,omitempty"`
	// Cltt is the client last transaction time (Unix seconds) when the file
	// has a cltt column; nil otherwise.
	Cltt *int64 `json:"cltt,omitempty"`
	// Expire is the raw expiry (Unix seconds, 0 = never expires).
	Expire *int64 `json:"expire,omitempty"`
	// ExpiresAt is Expire in Unix milliseconds (pairs with the API's ms
	// timestamps); nil when Expire is missing or 0.
	ExpiresAt *int64 `json:"expiresAt,omitempty"`
	// RemainingSeconds is Expire minus the collection time (negative when the
	// lease already expired); nil when Expire is missing or 0.
	RemainingSeconds *int64 `json:"remainingSeconds,omitempty"`
	SubnetID         string `json:"subnetId,omitempty"`
	PoolID           string `json:"poolId,omitempty"`
	// Source is the logical lease file path the row was read from.
	Source string `json:"source"`
}

// LeaseFacts is the "Kea leases" section.
type LeaseFacts struct {
	SectionStatus
	Items []Lease `json:"items"`
}

// ---------------------------------------------------------------------------
// Host health
// ---------------------------------------------------------------------------

// LoadAverage is /proc/loadavg. Each value is nil when it could not be parsed.
type LoadAverage struct {
	Load1  *float64 `json:"load1"`
	Load5  *float64 `json:"load5"`
	Load15 *float64 `json:"load15"`
}

// MemoryInfo is /proc/meminfo in bytes. Every field is nil when the kernel did
// not report the corresponding key; no values are estimated.
type MemoryInfo struct {
	TotalBytes     *uint64 `json:"totalBytes"`
	FreeBytes      *uint64 `json:"freeBytes"`
	AvailableBytes *uint64 `json:"availableBytes"`
	// UsedBytes is TotalBytes - AvailableBytes when both are known.
	UsedBytes      *uint64 `json:"usedBytes"`
	SwapTotalBytes *uint64 `json:"swapTotalBytes"`
	SwapFreeBytes  *uint64 `json:"swapFreeBytes"`
	// SwapUsedBytes is SwapTotalBytes - SwapFreeBytes when both are known.
	SwapUsedBytes *uint64 `json:"swapUsedBytes"`
}

// DiskUsage is statfs(2) output for one mount point.
type DiskUsage struct {
	Path           string  `json:"path"`
	TotalBytes     *uint64 `json:"totalBytes"`
	UsedBytes      *uint64 `json:"usedBytes"`
	AvailableBytes *uint64 `json:"availableBytes"`
	// UsedPercent is UsedBytes / TotalBytes * 100; nil when TotalBytes is 0.
	UsedPercent *float64 `json:"usedPercent"`
}

// DisksInfo holds statfs for the root filesystem and the VyOS config mount.
// nil means statfs failed or is unsupported on this platform.
type DisksInfo struct {
	Root   *DiskUsage `json:"root"`
	Config *DiskUsage `json:"config"`
}

// TemperatureReading is one sysfs temperature sensor in degrees Celsius.
type TemperatureReading struct {
	// Source is the sensor path relative to /sys/class, e.g.
	// "thermal/thermal_zone0" or "hwmon/hwmon0/temp1_input".
	Source string `json:"source"`
	Kind   string `json:"kind"` // "thermal" | "hwmon"
	Label  string `json:"label,omitempty"`
	// Chip is the hwmon chip name (sysfs "name") for hwmon sensors.
	Chip    string  `json:"chip,omitempty"`
	Celsius float64 `json:"celsius"`
}

// EDACController is the error count of one EDAC memory controller (mcN).
type EDACController struct {
	Name                string  `json:"name"`
	CorrectableErrors   *uint64 `json:"correctableErrors"`
	UncorrectableErrors *uint64 `json:"uncorrectableErrors"`
}

// EDACInfo is the memory error report from /sys/devices/system/edac/mc.
// Controllers is never empty when EDACInfo is non-nil.
type EDACInfo struct {
	Controllers []EDACController `json:"controllers"`
	// CorrectableErrors / UncorrectableErrors are sums over all controllers,
	// but only when every controller reported that counter; otherwise nil.
	CorrectableErrors   *uint64 `json:"correctableErrors"`
	UncorrectableErrors *uint64 `json:"uncorrectableErrors"`
}

// Normalized service status values for ServiceFact.Status.
const (
	ServiceRunning  = "running"
	ServiceStarting = "starting"
	ServiceStopping = "stopping"
	ServiceStopped  = "stopped"
	ServiceFailed   = "failed"
	ServiceAbsent   = "absent"
	ServiceUnknown  = "unknown"
)

// ServiceFact is a systemd unit state observed via `systemctl show`.
type ServiceFact struct {
	Unit        string `json:"unit"`
	LoadState   string `json:"loadState,omitempty"`
	ActiveState string `json:"activeState,omitempty"`
	SubState    string `json:"subState,omitempty"`
	// Status is one of the Service* constants.
	Status string `json:"status"`
}

// ServiceFacts is the observed service section. Available is false when
// systemctl is missing/failed or service probing is disabled.
type ServiceFacts struct {
	SectionStatus
	Items []ServiceFact `json:"items"`
}

// Health is the host health section. CPU, Load, Memory, UptimeSeconds, Disks
// entries and EDAC are nil when unavailable; Temperature readings are empty
// (and MaxTemperatureCelsius nil) when no sensor could be read.
type Health struct {
	Load *LoadAverage `json:"load,omitempty"`
	// CPU is overall CPU utilisation in percent (0-100), derived from the delta
	// of /proc/stat aggregate busy/total jiffies between two collections. It is
	// nil on the first sample, after a counter reset/CPU hotplug, and when
	// /proc/stat cannot be read.
	CPU *float64 `json:"cpu,omitempty"`
	// CPUCores is the number of CPUs usable by this process (runtime.NumCPU).
	CPUCores      int                  `json:"cpuCores"`
	Memory        *MemoryInfo          `json:"memory,omitempty"`
	UptimeSeconds *float64             `json:"uptimeSeconds,omitempty"`
	Disks         DisksInfo            `json:"disks"`
	Temperatures  []TemperatureReading `json:"temperatures"`
	// MaxTemperatureCelsius is the hottest readable sensor; nil when none.
	MaxTemperatureCelsius *float64     `json:"maxTemperatureCelsius,omitempty"`
	EDAC                  *EDACInfo    `json:"edac,omitempty"`
	Services              ServiceFacts `json:"services"`
	// Errors records sources that could not be read (never contains secrets).
	Errors []string `json:"errors,omitempty"`
}

// ---------------------------------------------------------------------------
// Snapshot and derived rates
// ---------------------------------------------------------------------------

// Snapshot is one bounded read-only observation of the local host.
type Snapshot struct {
	CollectedAt time.Time      `json:"collectedAt"`
	Interfaces  InterfaceFacts `json:"interfaces"`
	Routes      RouteFacts     `json:"routes"`
	Health      Health         `json:"health"`
	Leases      LeaseFacts     `json:"leases"`
	Neighbors   NeighborFacts  `json:"neighbors"`
}

// InterfaceRate is the average throughput of one interface between two
// snapshots. Each rate is nil when it cannot be computed (missing counters on
// either snapshot, or the counter went backwards / was reset).
type InterfaceRate struct {
	Name               string   `json:"name"`
	ElapsedSeconds     float64  `json:"elapsedSeconds"`
	RxBytesPerSecond   *float64 `json:"rxBytesPerSecond,omitempty"`
	TxBytesPerSecond   *float64 `json:"txBytesPerSecond,omitempty"`
	RxPacketsPerSecond *float64 `json:"rxPacketsPerSecond,omitempty"`
	TxPacketsPerSecond *float64 `json:"txPacketsPerSecond,omitempty"`
}

// StatFSInfo is the portable subset of statfs(2) used for disk usage.
type StatFSInfo struct {
	Blocks    uint64
	Bfree     uint64
	Bavail    uint64
	Files     uint64
	Ffree     uint64
	BlockSize uint64
}

// StatFSFunc returns filesystem statistics for an absolute mount path.
type StatFSFunc func(path string) (StatFSInfo, error)

// ---------------------------------------------------------------------------
// Conntrack active connections
// ---------------------------------------------------------------------------

// ConntrackEntry is one active Linux netfilter conntrack session parsed from
// /proc/net/nf_conntrack or `conntrack -L -o extended`.
type ConntrackEntry struct {
	Family       string `json:"family"`
	Protocol     string `json:"protocol"`
	State        string `json:"state,omitempty"`
	SrcIP        string `json:"srcIp"`
	SrcPort      int    `json:"srcPort,omitempty"`
	DstIP        string `json:"dstIp"`
	DstPort      int    `json:"dstPort,omitempty"`
	ReplySrcIP   string `json:"replySrcIp,omitempty"`
	ReplyDstIP   string `json:"replyDstIp,omitempty"`
	BytesOrig    uint64 `json:"bytesOrig"`
	BytesReply   uint64 `json:"bytesReply"`
	PacketsOrig  uint64 `json:"packetsOrig"`
	PacketsReply uint64 `json:"packetsReply"`
	TTLSeconds   int    `json:"ttlSeconds,omitempty"`
	Assured      bool   `json:"assured,omitempty"`
}

// ConntrackFacts is the bounded active conntrack snapshot. Count/Max come from
// /proc/sys/net/netfilter/nf_conntrack_{count,max} when readable.
type ConntrackFacts struct {
	SectionStatus
	Count  *int64           `json:"count,omitempty"`
	Max    *int64           `json:"max,omitempty"`
	Source string           `json:"source,omitempty"`
	Items  []ConntrackEntry `json:"items"`
}

// ---------------------------------------------------------------------------
// Firewall kernel drop/reject logs
// ---------------------------------------------------------------------------

// FirewallLogEntry is one netfilter/VyOS firewall log line parsed from
// `journalctl -k`.
type FirewallLogEntry struct {
	ID         string `json:"id"`
	Timestamp  int64  `json:"ts"`
	Action     string `json:"action"`
	Chain      string `json:"chain,omitempty"`
	Rule       string `json:"rule,omitempty"`
	Prefix     string `json:"prefix,omitempty"`
	InIface    string `json:"inIface,omitempty"`
	OutIface   string `json:"outIface,omitempty"`
	SrcIP      string `json:"srcIp"`
	DstIP      string `json:"dstIp"`
	Protocol   string `json:"protocol"`
	SrcPort    int    `json:"srcPort,omitempty"`
	DstPort    int    `json:"dstPort,omitempty"`
	RawSummary string `json:"rawSummary,omitempty"`
}

// FirewallLogFacts is the bounded read-only firewall kernel log snapshot.
type FirewallLogFacts struct {
	SectionStatus
	Source string             `json:"source,omitempty"`
	Items  []FirewallLogEntry `json:"items"`
}

// PrivilegedSnapshot bundles read-only host observations that may require
// root or journal/kea group membership on hardened hosts (bridged via guardd).
type PrivilegedSnapshot struct {
	CollectedAt  time.Time        `json:"collectedAt"`
	Conntrack    ConntrackFacts   `json:"conntrack"`
	FirewallLogs FirewallLogFacts `json:"firewallLogs"`
	Leases       LeaseFacts       `json:"leases"`
}
