package changes

// This file holds the router domain DTOs shared by change preparation, the demo
// state machine and the live VyOS parsers. JSON tags mirror shared/types.ts.

const (
	ModeDemo = "demo"
	ModeLive = "live"

	ChainForward = "forward"
	ChainInput   = "input"
	ChainOutput  = "output"

	AliasTypeAddress = "address"
	AliasTypeNetwork = "network"
	AliasTypePort    = "port"
	AliasTypeMac     = "mac"

	// FirewallFamilyIPv4 / FirewallFamilyIPv6 select the VyOS firewall table.
	// Both use the same lossless rule model; unsupported leaves stay read-only.
	FirewallFamilyIPv4 = "ipv4"
	FirewallFamilyIPv6 = "ipv6"

	// ErrorReadOnlyRule is the API error code returned when a caller tries to
	// edit, toggle or delete a rule that cannot be rebuilt losslessly.
	ErrorReadOnlyRule = "READ_ONLY_RULE"
)

// ChainNames lists the firewall chains in their canonical order.
var ChainNames = []string{ChainForward, ChainInput, ChainOutput}

// Ptr returns a pointer to v.
func Ptr[T any](v T) *T { return &v }

type InterfaceInfo struct {
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	Description string   `json:"description"`
	Addresses   []string `json:"addresses"`
	Mac         *string  `json:"mac"`
	MTU         int      `json:"mtu"`
	SpeedMbps   *int     `json:"speedMbps"`
	AdminUp     bool     `json:"adminUp"`
	OperStatus  string   `json:"operStatus"`
	RxBps       *float64 `json:"rxBps"`
	TxBps       *float64 `json:"txBps"`
	RxBytes     *float64 `json:"rxBytes"`
	TxBytes     *float64 `json:"txBytes"`
	RxErrors    *int64   `json:"rxErrors"`
	TxErrors    *int64   `json:"txErrors"`
}

type TrafficPoint struct {
	T    int64   `json:"t"`
	Down float64 `json:"down"`
	Up   float64 `json:"up"`
}

type HealthData struct {
	CPU         *float64  `json:"cpu"`
	Memory      *float64  `json:"memory"`
	Disk        *float64  `json:"disk"`
	Temperature *float64  `json:"temperature"`
	Load        []float64 `json:"load"`
}

type AppUsage struct {
	App      string  `json:"app"`
	Category string  `json:"category"`
	Bytes    float64 `json:"bytes"`
	Sessions int64   `json:"sessions"`
}

type FirewallAliasRef struct {
	Type string `json:"type"`
	Name string `json:"name"`
}

type FirewallAlias struct {
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	Description string   `json:"description"`
	Members     []string `json:"members"`
	UsedBy      int      `json:"usedBy"`
	CreatedAt   *int64   `json:"createdAt"`
}

type FirewallRule struct {
	ID                   int               `json:"id"`
	Description          string            `json:"description"`
	Action               string            `json:"action"`
	Protocol             *string           `json:"protocol"`
	Source               *string           `json:"source"`
	SourcePort           *string           `json:"sourcePort"`
	Destination          *string           `json:"destination"`
	DestinationPort      *string           `json:"destinationPort"`
	SourceGroup          *FirewallAliasRef `json:"sourceGroup"`
	DestinationGroup     *FirewallAliasRef `json:"destinationGroup"`
	SourcePortGroup      *FirewallAliasRef `json:"sourcePortGroup"`
	DestinationPortGroup *FirewallAliasRef `json:"destinationPortGroup"`
	Enabled              bool              `json:"enabled"`
	Log                  bool              `json:"log"`
	// InboundInterface / InboundInterfaceGroup mirror the VyOS
	// inbound-interface { name | group } match. Production input rules use
	// names such as br0/eth3/pppoe1; interface groups are read-only model data.
	InboundInterface      *string `json:"inboundInterface"`
	InboundInterfaceGroup *string `json:"inboundInterfaceGroup"`
	// ConnectionState lists VyOS state connection-state values (established,
	// related, ...). Parsed from both new and legacy state node syntax.
	ConnectionState []string `json:"connectionState"`
	// Limit mirrors the VyOS limit { rate burst } node.
	LimitRate  *string `json:"limitRate"`
	LimitBurst *int    `json:"limitBurst"`
	// Icmp mirrors the VyOS icmp { type code type-name } node.
	IcmpType     *string `json:"icmpType"`
	IcmpCode     *string `json:"icmpCode"`
	IcmpTypeName *string `json:"icmpTypeName"`
	// Family is "ipv4" or "ipv6". Legacy records may leave it empty, treated as IPv4.
	Family string `json:"family"`
	// ReadOnly marks rules that could not be rebuilt losslessly (unknown
	// leaves, unsupported action/protocol, IPv6, ...). Unsupported lists the
	// machine-readable reasons and ReadOnlyReason carries a human explanation.
	ReadOnly       bool     `json:"readOnly"`
	ReadOnlyReason *string  `json:"readOnlyReason"`
	Unsupported    []string `json:"unsupported"`
	Hits           *int64   `json:"hits"`
	Bytes          *float64 `json:"bytes"`
	LastHitAt      *int64   `json:"lastHitAt"`
	CreatedAt      *int64   `json:"createdAt"`
	ManagedBy      *string  `json:"managedBy"`
	ClientID       *string  `json:"clientId"`
	GroupID        *string  `json:"groupId"`
}

// FirewallIPv6Chain is the firewall ipv6 filter view. Rules use the same
// lossless subset as IPv4; unsupported rules remain individually read-only.
type FirewallIPv6Chain struct {
	Configured    bool           `json:"configured"`
	DefaultAction string         `json:"defaultAction"`
	Rules         []FirewallRule `json:"rules"`
	ReadOnly      bool           `json:"readOnly"`
}

type FirewallChainState struct {
	Name          string         `json:"name"`
	DefaultAction string         `json:"defaultAction"`
	Rules         []FirewallRule `json:"rules"`
	// IPv6 is the firewall ipv6 <name> filter view. It is nil for demo/legacy
	// data that carries no IPv6 information.
	IPv6 *FirewallIPv6Chain `json:"ipv6,omitempty"`
}

type FirewallSet map[string]*FirewallChainState

type StatefulCounts struct {
	Established int64 `json:"established"`
	Related     int64 `json:"related"`
	Invalid     int64 `json:"invalid"`
}

type NatRule struct {
	ID               int      `json:"id"`
	Description      string   `json:"description"`
	Protocol         string   `json:"protocol"`
	InboundInterface string   `json:"inboundInterface"`
	ExternalPort     int      `json:"externalPort"`
	InternalAddress  string   `json:"internalAddress"`
	InternalPort     int      `json:"internalPort"`
	SourceCidr       *string  `json:"sourceCidr"`
	Enabled          bool     `json:"enabled"`
	Hits             *int64   `json:"hits"`
	Bytes            *float64 `json:"bytes"`
	CreatedAt        *int64   `json:"createdAt"`
}

type Masquerade struct {
	Enabled       bool    `json:"enabled"`
	InterfaceName *string `json:"interfaceName"`
}

// SourceNatReadOnlyReason explains why source NAT rules are observation-only.
const SourceNatReadOnlyReason = "源 NAT 规则当前仅支持只读查看：本控制台只写入目的 NAT（端口转发），不会生成或修改任何 source NAT 规则。"

// SourceNatGroupRef references a VyOS group used as a source NAT rule
// condition. Kind is the VyOS group node name (network-group, address-group,
// port-group, mac-group, ...); Name is the referenced group name.
type SourceNatGroupRef struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// SourceNatRule is the read-only observation model of one VyOS
// `nat source rule <N>` entry. Source NAT is never written by this console, so
// ReadOnly is always true and ReadOnlyReason is always set.
//
// Only conditions that can be represented losslessly are exposed. Any other
// rule attribute is reported by dotted field path in Unsupported (field names
// and structural codes only, never configuration values), and the rule itself
// is always returned — nothing is silently hidden. All slices are non-nil.
type SourceNatRule struct {
	ID                    int                 `json:"id"`
	Description           string              `json:"description"`
	Enabled               bool                `json:"enabled"`
	Log                   bool                `json:"log"`
	OutboundInterface     *string             `json:"outboundInterface"`
	OutboundInterfaceKind string              `json:"outboundInterfaceKind"`
	InboundInterface      *string             `json:"inboundInterface"`
	InboundInterfaceKind  string              `json:"inboundInterfaceKind"`
	SourceAddresses       []string            `json:"sourceAddresses"`
	SourcePorts           []string            `json:"sourcePorts"`
	SourceGroups          []SourceNatGroupRef `json:"sourceGroups"`
	DestinationAddresses  []string            `json:"destinationAddresses"`
	DestinationPorts      []string            `json:"destinationPorts"`
	DestinationGroups     []SourceNatGroupRef `json:"destinationGroups"`
	Protocol              *string             `json:"protocol"`
	TranslationAddress    *string             `json:"translationAddress"`
	TranslationPort       *string             `json:"translationPort"`
	ReadOnly              bool                `json:"readOnly"`
	ReadOnlyReason        *string             `json:"readOnlyReason"`
	Unsupported           []string            `json:"unsupported"`
}

type StaticRoute struct {
	Destination string `json:"destination"`
	NextHop     string `json:"nextHop"`
	Description string `json:"description"`
	Enabled     bool   `json:"enabled"`
	CreatedAt   *int64 `json:"createdAt"`
}

type ClientDevice struct {
	ID            string  `json:"id"`
	Name          string  `json:"name"`
	Hostname      string  `json:"hostname"`
	IP            string  `json:"ip"`
	Mac           string  `json:"mac"`
	Vendor        string  `json:"vendor"`
	DeviceType    string  `json:"deviceType"`
	Connection    string  `json:"connection"`
	AccessPoint   *string `json:"accessPoint"`
	SignalDbm     *int    `json:"signalDbm"`
	Online        bool    `json:"online"`
	FirstSeen     int64   `json:"firstSeen"`
	LastSeen      int64   `json:"lastSeen"`
	UploadBytes   float64 `json:"uploadBytes"`
	DownloadBytes float64 `json:"downloadBytes"`
	OS            *string `json:"os"`
}

type DhcpPool struct {
	ID               string   `json:"id"`
	NetworkName      string   `json:"networkName"`
	Subnet           string   `json:"subnet"`
	SubnetID         *int     `json:"subnetId,omitempty"`
	RangeName        string   `json:"rangeName,omitempty"`
	RangeStart       string   `json:"rangeStart"`
	RangeEnd         string   `json:"rangeEnd"`
	Gateway          string   `json:"gateway"`
	DNSServers       []string `json:"dnsServers"`
	LeaseTimeSeconds int      `json:"leaseTimeSeconds"`
}

type DhcpLease struct {
	ID        string `json:"id"`
	Hostname  string `json:"hostname"`
	IP        string `json:"ip"`
	Mac       string `json:"mac"`
	PoolID    string `json:"poolId"`
	Status    string `json:"status"`
	ExpiresAt *int64 `json:"expiresAt"`
	IsStatic  bool   `json:"isStatic"`
}

type DhcpReservation struct {
	ID          string `json:"id"`
	Hostname    string `json:"hostname"`
	IP          string `json:"ip"`
	Mac         string `json:"mac"`
	NetworkName string `json:"networkName"`
	Subnet      string `json:"subnet"`
	CreatedAt   *int64 `json:"createdAt"`
}

type DnsUpstream struct {
	Address    string `json:"address"`
	Protocol   string `json:"protocol"`
	LatencyMs  *int64 `json:"latencyMs"`
	Status     string `json:"status"`
	Queries24h *int64 `json:"queries24h"`
}

type StaticHostMapping struct {
	Hostname string   `json:"hostname"`
	IP       string   `json:"ip"`
	Aliases  []string `json:"aliases"`
}

type DhcpData struct {
	Mode         string              `json:"mode"`
	Pools        []DhcpPool          `json:"pools"`
	Leases       []DhcpLease         `json:"leases"`
	Reservations []DhcpReservation   `json:"reservations"`
	DNSUpstreams []DnsUpstream       `json:"dnsUpstreams"`
	HostMappings []StaticHostMapping `json:"hostMappings"`
	Notices      []string            `json:"notices,omitempty"`
}

type SecurityEvent struct {
	ID          string  `json:"id"`
	Ts          int64   `json:"ts"`
	Severity    string  `json:"severity"`
	Title       string  `json:"title"`
	Category    string  `json:"category"`
	Description string  `json:"description"`
	SourceIP    *string `json:"sourceIp"`
	SourcePort  *int    `json:"sourcePort"`
	TargetIP    *string `json:"targetIp"`
	TargetPort  *int    `json:"targetPort"`
	ClientID    *string `json:"clientId"`
	ClientName  *string `json:"clientName"`
	Action      string  `json:"action"`
	Rule        *string `json:"rule"`
	Signature   *string `json:"signature"`
	Protocol    *string `json:"protocol"`
	Domain      *string `json:"domain"`
	Count       *int    `json:"count"`
	Resolved    bool    `json:"resolved"`
}

type ChainRuleRef struct {
	Chain string `json:"chain"`
	ID    int    `json:"id"`
}

type ActiveBlock struct {
	GroupID   string         `json:"groupId"`
	IP        string         `json:"ip"`
	Reason    string         `json:"reason"`
	CreatedAt *int64         `json:"createdAt"`
	Rules     []ChainRuleRef `json:"rules"`
	Degraded  bool           `json:"degraded"`
	Warning   *string        `json:"warning"`
}

type SecurityControl struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Detail string `json:"detail"`
	Status string `json:"status"`
}

type WireGuardPeer struct {
	Name                   string   `json:"name"`
	Description            string   `json:"description"`
	PublicKey              string   `json:"publicKey"`
	PresharedKeyConfigured bool     `json:"presharedKeyConfigured"`
	Endpoint               *string  `json:"endpoint"`
	AllowedIPs             []string `json:"allowedIps"`
	PersistentKeepalive    *int     `json:"persistentKeepalive"`
	Enabled                bool     `json:"enabled"`
	LatestHandshakeAt      *int64   `json:"latestHandshakeAt"`
	RxBytes                *float64 `json:"rxBytes"`
	TxBytes                *float64 `json:"txBytes"`
}

type WireGuardInterface struct {
	Name                 string          `json:"name"`
	Description          string          `json:"description"`
	Addresses            []string        `json:"addresses"`
	ListenPort           *int            `json:"listenPort"`
	MTU                  *int            `json:"mtu"`
	PrivateKeyConfigured bool            `json:"privateKeyConfigured"`
	PublicKey            *string         `json:"publicKey"`
	Enabled              bool            `json:"enabled"`
	Peers                []WireGuardPeer `json:"peers"`
}

type WireGuardData struct {
	Mode       string               `json:"mode"`
	Interfaces []WireGuardInterface `json:"interfaces"`
	Notices    []string             `json:"notices"`
}
