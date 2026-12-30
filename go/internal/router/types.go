// Package router implements the Vantage router domain: the deterministic demo
// router state machine and the live VyOS-backed reader/writer, both exposing
// the same Service interface consumed by the HTTP layer and the change engine.
package router

import "vantage/internal/changes"

// RouterMeta is the router identity block embedded in overview/system payloads.
type RouterMeta struct {
	Hostname      string `json:"hostname"`
	Version       string `json:"version"`
	Model         string `json:"model"`
	Site          string `json:"site"`
	Timezone      string `json:"timezone"`
	UptimeSeconds *int64 `json:"uptimeSeconds"`
}

type TrafficData struct {
	Range    string                 `json:"range"`
	Down     float64                `json:"down"`
	Up       float64                `json:"up"`
	Series   []changes.TrafficPoint `json:"series"`
	PeakDown float64                `json:"peakDown"`
	PeakUp   float64                `json:"peakUp"`
}

type OverviewStats struct {
	OnlineClients  *int64 `json:"onlineClients"`
	TotalClients   *int64 `json:"totalClients"`
	ActiveSessions *int64 `json:"activeSessions"`
	BlockedToday   *int64 `json:"blockedToday"`
}

type CollectorInfo struct {
	Netflow    bool `json:"netflow"`
	HTTPIngest bool `json:"httpIngest"`
}

// InterfaceAddress is one runtime kernel address of an interface (IPv4 or
// IPv6) as observed by hostfacts. Dynamic addresses (PPPoE, DHCP, SLAAC,
// privacy extensions) are flagged so the UI can tell them apart from the
// literal addresses declared in the VyOS configuration.
type InterfaceAddress struct {
	Family                   string  `json:"family"`
	CIDR                     string  `json:"cidr"`
	Local                    string  `json:"local"`
	PrefixLen                *int    `json:"prefixLen"`
	Peer                     *string `json:"peer"`
	Scope                    string  `json:"scope"`
	Label                    string  `json:"label"`
	Dynamic                  bool    `json:"dynamic"`
	Deprecated               bool    `json:"deprecated"`
	Tentative                bool    `json:"tentative"`
	DadFailed                bool    `json:"dadFailed"`
	ValidLifeTimeSeconds     *uint64 `json:"validLifeTimeSeconds"`
	PreferredLifeTimeSeconds *uint64 `json:"preferredLifeTimeSeconds"`
}

// InterfaceConfigInfo describes which guarded configuration actions the API
// will currently accept for an interface, plus the reason an action is blocked.
// Reasons are advisory UI text; the server always re-validates staged changes.
type InterfaceConfigInfo struct {
	Management         bool   `json:"management"`
	Admin              bool   `json:"admin"`
	AdminReason        string `json:"adminReason,omitempty"`
	Delete             bool   `json:"delete"`
	DeleteReason       string `json:"deleteReason,omitempty"`
	BridgeMember       bool   `json:"bridgeMember"`
	BridgeMemberReason string `json:"bridgeMemberReason,omitempty"`
}

// InterfaceInfo is the API shape of a network interface. It embeds the legacy
// changes.InterfaceInfo fields unchanged (name/type/description/addresses/mac/
// mtu/speedMbps/adminUp/operStatus/rxBps/txBps/rxBytes/txBytes/rxErrors/
// txErrors) and adds runtime-only, nullable fields observed by hostfacts.
//
// Semantics of the legacy fields in live mode:
//   - addresses: runtime addresses when a runtime observation is available and
//     the interface exists in the kernel; otherwise the configured addresses.
//     addressesSource says which one it is.
//   - mac/mtu/adminUp/operStatus: runtime values when observed, configured
//     fallbacks otherwise.
//   - rxBytes/txBytes/rxErrors/txErrors/rxBps/txBps: nil unless observed.
type InterfaceInfo struct {
	changes.InterfaceInfo
	// Configured is true when the interface has a VyOS running-config node.
	Configured bool `json:"configured"`
	// RuntimePresent is true when the kernel reports the interface.
	RuntimePresent bool `json:"runtimePresent"`
	// RuntimeAvailable is true when the hostfacts interface section was read
	// successfully. When false, RuntimePresent=false only means "not observed".
	RuntimeAvailable bool `json:"runtimeAvailable"`
	// Origin: "config+runtime" | "config-only" | "runtime-only" | "unknown".
	// "unknown" is used when no runtime observation is available.
	Origin string `json:"origin"`
	// AddressesSource: "runtime" | "config" | "none" — what legacy addresses holds.
	AddressesSource string `json:"addressesSource"`
	// ConfiguredAddresses mirrors the VyOS address nodes.
	ConfiguredAddresses []string `json:"configuredAddresses"`
	// Members lists configured bridge/bond member interfaces (bridges only).
	Members []string `json:"members,omitempty"`
	// Config is the guarded interface write capability summary.
	Config InterfaceConfigInfo `json:"config"`
	// RuntimeAddresses are the kernel-assigned addresses (empty when none).
	RuntimeAddresses []InterfaceAddress `json:"runtimeAddresses"`
	// ConfiguredMac is the VyOS hw-id/mac node, if configured.
	ConfiguredMac *string `json:"configuredMac"`
	// OperState is the lower-case kernel operstate (up, down, unknown, dormant,
	// lowerlayerdown, notpresent, testing) or nil when not observed.
	OperState  *string `json:"operState"`
	Carrier    *bool   `json:"carrier"`
	LowerUp    *bool   `json:"lowerUp"`
	RuntimeMTU *int    `json:"runtimeMTU"`
	Master     *string `json:"master"`
	Kind       *string `json:"kind"`
	RxPackets  *int64  `json:"rxPackets"`
	TxPackets  *int64  `json:"txPackets"`
	RxDrops    *int64  `json:"rxDrops"`
	TxDrops    *int64  `json:"txDrops"`
	RxOverrun  *int64  `json:"rxOverrun"`
	TxOverrun  *int64  `json:"txOverrun"`
}

// DiskUsage is statfs output for one mount point.
type DiskUsage struct {
	Path           string   `json:"path"`
	TotalBytes     *int64   `json:"totalBytes"`
	UsedBytes      *int64   `json:"usedBytes"`
	AvailableBytes *int64   `json:"availableBytes"`
	UsedPercent    *float64 `json:"usedPercent"`
}

// TemperatureReading is one thermal/hwmon sensor in degrees Celsius.
type TemperatureReading struct {
	Source  string  `json:"source"`
	Kind    string  `json:"kind"`
	Label   string  `json:"label"`
	Chip    string  `json:"chip"`
	Celsius float64 `json:"celsius"`
}

// EDACController is one memory controller's machine-check counters.
type EDACController struct {
	Name                string `json:"name"`
	CorrectableErrors   *int64 `json:"correctableErrors"`
	UncorrectableErrors *int64 `json:"uncorrectableErrors"`
}

// EdacHealth is the EDAC memory error report. Nil when EDAC is unavailable.
type EdacHealth struct {
	Controllers         []EDACController `json:"controllers"`
	CorrectableErrors   *int64           `json:"correctableErrors"`
	UncorrectableErrors *int64           `json:"uncorrectableErrors"`
}

// HealthData is the health block embedded in overview/system. The legacy fields
// (cpu/memory/disk/temperature/load) keep their JSON names and are null when
// unobserved. cpu is hostfacts' /proc/stat delta utilisation (nil on the first
// sample or after a reset/hotplug); memory/disk/temperature/load are derived
// from real host readings. New fields are nullable/empty when the source was
// not readable — never 0.
type HealthData struct {
	changes.HealthData
	CPUCores             *int                 `json:"cpuCores"`
	MemoryTotalBytes     *int64               `json:"memoryTotalBytes"`
	MemoryUsedBytes      *int64               `json:"memoryUsedBytes"`
	MemoryAvailableBytes *int64               `json:"memoryAvailableBytes"`
	SwapTotalBytes       *int64               `json:"swapTotalBytes"`
	SwapUsedBytes        *int64               `json:"swapUsedBytes"`
	SwapPercent          *float64             `json:"swapPercent"`
	Disks                []DiskUsage          `json:"disks"`
	Temperatures         []TemperatureReading `json:"temperatures"`
	EDAC                 *EdacHealth          `json:"edac"`
	CollectedAt          *int64               `json:"collectedAt"`
	Errors               []string             `json:"errors"`
}

type OverviewData struct {
	Mode         string                  `json:"mode"`
	GeneratedAt  int64                   `json:"generatedAt"`
	Router       RouterMeta              `json:"router"`
	Traffic      TrafficData             `json:"traffic"`
	Stats        OverviewStats           `json:"stats"`
	Health       HealthData              `json:"health"`
	Interfaces   []InterfaceInfo         `json:"interfaces"`
	TopApps      []changes.AppUsage      `json:"topApps"`
	RecentEvents []changes.SecurityEvent `json:"recentEvents"`
	Collector    CollectorInfo           `json:"collector"`
}

// KernelRouteNexthop is one member of a multipath kernel route.
type KernelRouteNexthop struct {
	Via    string   `json:"via"`
	Dev    string   `json:"dev"`
	Weight int      `json:"weight"`
	Flags  []string `json:"flags"`
}

// KernelRoute is one entry of the actual kernel routing table (IPv4 or IPv6).
// origin classifies how the route was learned: connected | static | dynamic |
// kernel | other. default marks 0.0.0.0/0 and ::/0. protocol is the raw kernel
// protocol (kernel/static/dhcp/ra/bgp/...). Strings are empty when unknown.
type KernelRoute struct {
	Family         string               `json:"family"`
	Table          string               `json:"table"`
	Destination    string               `json:"destination"`
	Default        bool                 `json:"default"`
	Type           string               `json:"type"`
	Protocol       string               `json:"protocol"`
	Origin         string               `json:"origin"`
	Scope          string               `json:"scope"`
	Dev            string               `json:"dev"`
	Via            string               `json:"via"`
	PrefSrc        string               `json:"prefSrc"`
	Metric         *int                 `json:"metric"`
	Pref           string               `json:"pref"`
	ExpiresSeconds *int64               `json:"expiresSeconds"`
	MTU            *int                 `json:"mtu"`
	Flags          []string             `json:"flags"`
	Nexthops       []KernelRouteNexthop `json:"nexthops"`
}

type RouteData struct {
	Mode string `json:"mode"`
	// Routes is the configured static-route write model (VyOS running config).
	Routes []changes.StaticRoute `json:"routes"`
	// KernelRoutes is the actual kernel routing table observed by hostfacts
	// (both families, all tables). Empty array when not observed.
	KernelRoutes []KernelRoute `json:"kernelRoutes"`
	// RouteTableAvailable is true when the kernel route table was read.
	RouteTableAvailable bool `json:"routeTableAvailable"`
	// KernelRouteErrors lists why (part of) the kernel route table was unreadable.
	KernelRouteErrors []string `json:"kernelRouteErrors"`
	Notices           []string `json:"notices,omitempty"`
}

type FirewallData struct {
	Mode         string                  `json:"mode"`
	Chains       changes.FirewallSet     `json:"chains"`
	Aliases      []changes.FirewallAlias `json:"aliases"`
	BlockedToday *int64                  `json:"blockedToday"`
	TotalHits    *int64                  `json:"totalHits"`
	Stateful     *changes.StatefulCounts `json:"stateful"`
	Notices      []string                `json:"notices,omitempty"`
}

// SourceNatRuleBrief is the compact per-rule overview shown in the multi-WAN
// source NAT summary. It projects the read-only observation model; full
// conditions are in NatData.SourceRules.
type SourceNatRuleBrief struct {
	ID                    int     `json:"id"`
	Description           string  `json:"description"`
	Enabled               bool    `json:"enabled"`
	OutboundInterface     *string `json:"outboundInterface"`
	OutboundInterfaceKind string  `json:"outboundInterfaceKind"`
	TranslationAddress    *string `json:"translationAddress"`
	Masquerade            bool    `json:"masquerade"`
	ReadOnly              bool    `json:"readOnly"`
	UnsupportedCount      int     `json:"unsupportedCount"`
}

// SourceNatSummary is a small, read-only overview of every source NAT rule for
// the multi-WAN section: counts, the outbound interfaces/groups of enabled
// rules (in rule order, deduplicated) and one brief per rule. It is derived
// from the configured source rules only; kernel routes are not probed here.
type SourceNatSummary struct {
	Total                     int                  `json:"total"`
	Enabled                   int                  `json:"enabled"`
	Disabled                  int                  `json:"disabled"`
	Masquerade                int                  `json:"masquerade"`
	WithUnsupported           int                  `json:"withUnsupported"`
	EnabledOutboundInterfaces []string             `json:"enabledOutboundInterfaces"`
	EnabledOutboundGroups     []string             `json:"enabledOutboundGroups"`
	Rules                     []SourceNatRuleBrief `json:"rules"`
}

// NatData is GET /api/nat. Rules/Masquerade keep the destination-NAT write
// model and the legacy first-enabled-masquerade summary. SourceRules is the
// complete read-only observation of every `nat source rule <N>`;
// SourceReadOnly is true in live mode (source NAT writes are never generated)
// and false for demo data, where SourceRules is empty. All arrays are non-nil.
type NatData struct {
	Mode           string                  `json:"mode"`
	Rules          []changes.NatRule       `json:"rules"`
	Masquerade     changes.Masquerade      `json:"masquerade"`
	SourceRules    []changes.SourceNatRule `json:"sourceRules"`
	SourceReadOnly bool                    `json:"sourceReadOnly"`
	SourceSummary  SourceNatSummary        `json:"sourceSummary"`
	SourceNotice   string                  `json:"sourceNotice,omitempty"`
	Notices        []string                `json:"notices,omitempty"`
}

// ClientDevice is the API shape of a client/endpoint. It embeds the legacy
// changes.ClientDevice fields (id/name/ip/mac/vendor/deviceType/connection/
// accessPoint/signalDbm/online/firstSeen/lastSeen/uploadBytes/downloadBytes/os)
// but hostname and vendor are nullable: live endpoints built from Kea leases
// and ARP/neighbour entries do not know them when the source has no value.
// Live-only additions:
//   - ips: every observed address of the endpoint (primary ip first).
//   - sources: evidence list, subset of ["lease","neighbor"] ("demo" never).
//   - interface: neighbour device (br0/eth2/tailscale0/...), nil if unknown.
//   - lastSeenSource: "neighbor" | "lease-cltt" | "collected" | "".
//   - firstSeen is 0 (unknown) in live mode: no offline history is fabricated.
//   - uploadBytes/downloadBytes are 0 (not collected in live mode).
type ClientDevice struct {
	changes.ClientDevice
	Hostname       *string  `json:"hostname"`
	Vendor         *string  `json:"vendor"`
	IPs            []string `json:"ips"`
	Sources        []string `json:"sources"`
	Interface      *string  `json:"interface"`
	LastSeenSource string   `json:"lastSeenSource"`
}

type ClientData struct {
	Mode           string         `json:"mode"`
	Clients        []ClientDevice `json:"clients"`
	QuarantinedIDs []string       `json:"quarantinedIds"`
	// LeaseDataAvailable / NeighborDataAvailable report whether the Kea lease
	// files and the ARP/NDP neighbour table were readable.
	LeaseDataAvailable    bool     `json:"leaseDataAvailable"`
	NeighborDataAvailable bool     `json:"neighborDataAvailable"`
	CollectedAt           *int64   `json:"collectedAt"`
	Notices               []string `json:"notices,omitempty"`
}

// DnsUpstream is one DNS forwarder from the running config plus the result of
// a bounded active resolution probe (plain IPv4/IPv6 upstreams only).
//   - status: "healthy" (probe resolved) | "down" (probe failed/timed out) |
//     "unknown" (not probed, e.g. DoH/DoT or probe not attempted).
//   - protocol: "UDP" | "DoH" | "DoT".
//   - latencyMs: measured probe latency, nil unless the probe succeeded.
//   - probe: "dns" when an active probe applies, "none" otherwise.
//   - detail: probe result / reason, nil when healthy or not applicable.
//   - lastCheckedAt: epoch ms of the cached probe result, nil when not probed.
type DnsUpstream struct {
	changes.DnsUpstream
	Probe         string  `json:"probe"`
	Detail        *string `json:"detail"`
	LastCheckedAt *int64  `json:"lastCheckedAt"`
}

// DhcpLeaseSummary reports Kea lease counts and configured pool capacity.
// Every count is nil when its source was not readable; utilizationPercent is
// nil unless both the active count and a non-zero capacity are known.
// source: "kea" when the Kea lease files were readable, "none" otherwise.
type DhcpLeaseSummary struct {
	Source             string   `json:"source"`
	Available          bool     `json:"available"`
	Active             *int     `json:"active"`
	Expired            *int     `json:"expired"`
	Declined           *int     `json:"declined"`
	Capacity           *int     `json:"capacity"`
	UtilizationPercent *float64 `json:"utilizationPercent"`
	CollectedAt        *int64   `json:"collectedAt"`
}

// DhcpData embeds the legacy DHCP payload (mode/pools/leases/reservations) and
// overrides dnsUpstreams with probe-enriched entries. leaseSummary is always
// present in live mode and nil for demo data.
type DhcpData struct {
	changes.DhcpData
	DNSUpstreams []DnsUpstream     `json:"dnsUpstreams"`
	LeaseSummary *DhcpLeaseSummary `json:"leaseSummary"`
}

type SecurityStats struct {
	EventsToday    int64 `json:"eventsToday"`
	Blocked        int64 `json:"blocked"`
	Unresolved     int64 `json:"unresolved"`
	BlockedSources int64 `json:"blockedSources"`
}

type SecurityData struct {
	Mode         string                    `json:"mode"`
	Score        *int                      `json:"score"`
	Stats        SecurityStats             `json:"stats"`
	Events       []changes.SecurityEvent   `json:"events"`
	ActiveBlocks []changes.ActiveBlock     `json:"activeBlocks"`
	Controls     []changes.SecurityControl `json:"controls"`
	Notices      []string                  `json:"notices,omitempty"`
}

type ServiceStatus struct {
	Name   string `json:"name"`
	Label  string `json:"label"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

type StorageInfo struct {
	FlowRecords       int64   `json:"flowRecords"`
	AuditLogs         int64   `json:"auditLogs"`
	RetentionDays     int     `json:"retentionDays"`
	NetflowPort       *int    `json:"netflowPort"`
	HTTPIngestEnabled bool    `json:"httpIngestEnabled"`
	ConfirmSeconds    int     `json:"confirmSeconds"`
	APIEndpoint       *string `json:"apiEndpoint"`
}

type SystemData struct {
	Mode     string          `json:"mode"`
	Router   RouterMeta      `json:"router"`
	Health   HealthData      `json:"health"`
	Services []ServiceStatus `json:"services"`
	Storage  StorageInfo     `json:"storage"`
	Notices  []string        `json:"notices,omitempty"`
}

type SearchClient struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	IP     string `json:"ip"`
	Online bool   `json:"online"`
}

type SearchRule struct {
	Chain       string `json:"chain"`
	ID          int    `json:"id"`
	Description string `json:"description"`
	Action      string `json:"action"`
}

type SearchRoute struct {
	Destination string `json:"destination"`
	NextHop     string `json:"nextHop"`
}

type SearchFlow struct {
	ID    int64  `json:"id"`
	Label string `json:"label"`
	Ts    int64  `json:"ts"`
}

type SearchResults struct {
	Clients []SearchClient `json:"clients"`
	Rules   []SearchRule   `json:"rules"`
	Routes  []SearchRoute  `json:"routes"`
	Flows   []SearchFlow   `json:"flows"`
}

// WireGuardData is the response of GET /api/vpn/wireguard and the WireGuard
// view passed to change preparation.
type WireGuardData = changes.WireGuardData
