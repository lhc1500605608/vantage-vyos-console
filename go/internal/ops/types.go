package ops

// Mode selects deterministic synthetic results (demo) or real host probes (live).
type Mode string

const (
	ModeDemo Mode = "demo"
	ModeLive Mode = "live"
)

type DiagnosticKind string

const (
	DiagnosticPing       DiagnosticKind = "ping"
	DiagnosticTraceroute DiagnosticKind = "traceroute"
	DiagnosticDNS        DiagnosticKind = "dns"
	DiagnosticTCP        DiagnosticKind = "tcp"
)

type DnsRecordType string

const (
	DNSA     DnsRecordType = "A"
	DNSAAAA  DnsRecordType = "AAAA"
	DNSCNAME DnsRecordType = "CNAME"
	DNSMX    DnsRecordType = "MX"
	DNSTXT   DnsRecordType = "TXT"
	DNSNS    DnsRecordType = "NS"
)

type DiagnosticField struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// DiagnosticResult mirrors shared/types.ts DiagnosticResult.
type DiagnosticResult struct {
	Kind       DiagnosticKind    `json:"kind"`
	Target     string            `json:"target"`
	Mode       Mode              `json:"mode"`
	Source     string            `json:"source"`
	Simulated  bool              `json:"simulated"`
	OK         bool              `json:"ok"`
	StartedAt  int64             `json:"startedAt"`
	DurationMs float64           `json:"durationMs"`
	Summary    string            `json:"summary"`
	Fields     []DiagnosticField `json:"fields"`
	Lines      []string          `json:"lines"`
	Error      *string           `json:"error"`
}

// WolResult mirrors shared/types.ts WolResult.
type WolResult struct {
	MAC        string  `json:"mac"`
	Broadcast  string  `json:"broadcast"`
	Port       int     `json:"port"`
	OK         bool    `json:"ok"`
	Simulated  bool    `json:"simulated"`
	BytesSent  int     `json:"bytesSent"`
	StartedAt  int64   `json:"startedAt"`
	DurationMs float64 `json:"durationMs"`
	Summary    string  `json:"summary"`
	Warning    string  `json:"warning"`
}

// WolTarget mirrors shared/types.ts WolTarget: a persisted, named Wake-on-LAN device.
type WolTarget struct {
	ID                int64   `json:"id"`
	Name              string  `json:"name"`
	MAC               string  `json:"mac"`
	Host              *string `json:"host"`
	Broadcast         *string `json:"broadcast"`
	Interface         *string `json:"interface"`
	Note              *string `json:"note"`
	ClientID          *string `json:"clientId"`
	ClientName        *string `json:"clientName"`
	Enabled           bool    `json:"enabled"`
	LastWakeAt        *int64  `json:"lastWakeAt"`
	LastWakeOK        *bool   `json:"lastWakeOk"`
	LastWakeSimulated *bool   `json:"lastWakeSimulated"`
	LastWakeBytes     *int    `json:"lastWakeBytes"`
	LastWakeSummary   *string `json:"lastWakeSummary"`
	CreatedAt         int64   `json:"createdAt"`
	UpdatedAt         int64   `json:"updatedAt"`
}

// WolTargetList mirrors shared/types.ts WolTargetList.
type WolTargetList struct {
	Targets []WolTarget `json:"targets"`
}

// WolTargetResponse mirrors shared/types.ts WolTargetResponse.
type WolTargetResponse struct {
	Target WolTarget `json:"target"`
}

// WolTargetWakeResult mirrors shared/types.ts WolTargetWakeResult.
type WolTargetWakeResult struct {
	Target WolTarget `json:"target"`
	Result WolResult `json:"result"`
}

type TailscaleBackendState string

const (
	TailscaleRunning          TailscaleBackendState = "Running"
	TailscaleStarting         TailscaleBackendState = "Starting"
	TailscaleStopped          TailscaleBackendState = "Stopped"
	TailscaleNeedsLogin       TailscaleBackendState = "NeedsLogin"
	TailscaleNeedsMachineAuth TailscaleBackendState = "NeedsMachineAuth"
	TailscaleNoState          TailscaleBackendState = "NoState"
	TailscaleUnavailable      TailscaleBackendState = "Unavailable"
	TailscaleUnknown          TailscaleBackendState = "Unknown"
)

// TailscaleNode is the bounded, non-secret node view model from shared/types.ts.
type TailscaleNode struct {
	ID              string   `json:"id"`
	HostName        string   `json:"hostName"`
	DNSName         string   `json:"dnsName"`
	IPs             []string `json:"ips"`
	OS              string   `json:"os"`
	Online          bool     `json:"online"`
	ExitNode        bool     `json:"exitNode"`
	ExitNodeOption  bool     `json:"exitNodeOption"`
	LastSeenAt      *int64   `json:"lastSeenAt"`
	LastHandshakeAt *int64   `json:"lastHandshakeAt"`
	RxBytes         *float64 `json:"rxBytes"`
	TxBytes         *float64 `json:"txBytes"`
	Relay           *string  `json:"relay"`
	CurrentAddress  *string  `json:"currentAddress"`
	Tags            []string `json:"tags"`
	KeyExpiryAt     *int64   `json:"keyExpiryAt"`
}

// TailscaleStatus mirrors shared/types.ts TailscaleStatus. Timestamps are Unix milliseconds.
type TailscaleStatus struct {
	Mode           Mode                  `json:"mode"`
	Source         string                `json:"source"`
	Simulated      bool                  `json:"simulated"`
	Available      bool                  `json:"available"`
	Version        *string               `json:"version"`
	BackendState   TailscaleBackendState `json:"backendState"`
	TailnetName    *string               `json:"tailnetName"`
	MagicDNSSuffix *string               `json:"magicDnsSuffix"`
	Account        *string               `json:"account"`
	Self           *TailscaleNode        `json:"self"`
	Peers          []TailscaleNode       `json:"peers"`
	Health         []string              `json:"health"`
	Error          *string               `json:"error"`
	FetchedAt      int64                 `json:"fetchedAt"`
	Notes          []string              `json:"notes"`
}
