// Package telemetry implements the Vantage flow-audit domain: SQLite-backed flow
// storage and queries, CSV export, HTTP ingestion, the NetFlow v5 collector and
// deterministic demo traffic generation.
package telemetry

// Flow ranges accepted by the audit UI. Unknown values fall back to the 3h range.
const (
	Range1h  = "1h"
	Range3h  = "3h"
	Range24h = "24h"
)

// Flow actions and risk levels stored as text, mirroring shared/types.ts.
const (
	ActionAllow  = "allow"
	ActionBlock  = "block"
	ActionReject = "reject"

	RiskLow      = "low"
	RiskMedium   = "medium"
	RiskHigh     = "high"
	RiskCritical = "critical"

	ProtocolTCP   = "TCP"
	ProtocolUDP   = "UDP"
	ProtocolICMP  = "ICMP"
	ProtocolOther = "OTHER"
)

// Flow is a stored flow record. JSON field names match the Node/shared Flow type.
type Flow struct {
	ID            int64   `json:"id"`
	Ts            int64   `json:"ts"`
	ClientID      *string `json:"clientId"`
	ClientName    string  `json:"clientName"`
	SrcIP         string  `json:"srcIp"`
	SrcPort       int     `json:"srcPort"`
	DstIP         string  `json:"dstIp"`
	DstPort       int     `json:"dstPort"`
	Protocol      string  `json:"protocol"`
	Domain        *string `json:"domain"`
	App           string  `json:"app"`
	Category      string  `json:"category"`
	UploadBytes   int64   `json:"uploadBytes"`
	DownloadBytes int64   `json:"downloadBytes"`
	Packets       int64   `json:"packets"`
	DurationMs    int64   `json:"durationMs"`
	Action        string  `json:"action"`
	Risk          string  `json:"risk"`
	RiskReason    *string `json:"riskReason"`
	Rule          *string `json:"rule"`
	Country       *string `json:"country"`
	ASN           *string `json:"asn"`
}

// FlowInsert is a flow without its database-assigned id.
type FlowInsert struct {
	Ts            int64
	ClientID      *string
	ClientName    string
	SrcIP         string
	SrcPort       int
	DstIP         string
	DstPort       int
	Protocol      string
	Domain        *string
	App           string
	Category      string
	UploadBytes   int64
	DownloadBytes int64
	Packets       int64
	DurationMs    int64
	Action        string
	Risk          string
	RiskReason    *string
	Rule          *string
	Country       *string
	ASN           *string
}

// FlowQuery is the filter set accepted by the flow list and export endpoints.
type FlowQuery struct {
	Range    string
	Q        string
	Category string
	Risk     string
	Action   string
	ClientID string
	Page     int
	PageSize int
}

// FlowPage is the paginated flow list response.
type FlowPage struct {
	Items      []Flow `json:"items"`
	Total      int    `json:"total"`
	Page       int    `json:"page"`
	PageSize   int    `json:"pageSize"`
	TotalPages int    `json:"totalPages"`
}

// CategoryInsight is an aggregated category row.
type CategoryInsight struct {
	Name     string `json:"name"`
	Bytes    int64  `json:"bytes"`
	Sessions int64  `json:"sessions"`
}

// AppInsight is an aggregated application row.
type AppInsight struct {
	Name     string `json:"name"`
	Category string `json:"category"`
	Bytes    int64  `json:"bytes"`
	Sessions int64  `json:"sessions"`
}

// DomainInsight is an aggregated destination-domain row.
type DomainInsight struct {
	Domain   string `json:"domain"`
	Category string `json:"category"`
	Bytes    int64  `json:"bytes"`
	Sessions int64  `json:"sessions"`
}

// ClientInsight is an aggregated client row.
type ClientInsight struct {
	ClientID  *string `json:"clientId"`
	Name      string  `json:"name"`
	IP        string  `json:"ip"`
	BytesUp   int64   `json:"bytesUp"`
	BytesDown int64   `json:"bytesDown"`
	Sessions  int64   `json:"sessions"`
}

// FlowInsights is the response of GET /api/audit/insights.
type FlowInsights struct {
	Range      string            `json:"range"`
	Totals     InsightTotals     `json:"totals"`
	Categories []CategoryInsight `json:"categories"`
	Apps       []AppInsight      `json:"apps"`
	TopDomains []DomainInsight   `json:"topDomains"`
	TopClients []ClientInsight   `json:"topClients"`
}

// InsightTotals summarizes the selected window.
type InsightTotals struct {
	Sessions  int64 `json:"sessions"`
	BytesUp   int64 `json:"bytesUp"`
	BytesDown int64 `json:"bytesDown"`
	Blocked   int64 `json:"blocked"`
	HighRisk  int64 `json:"highRisk"`
}

// NetflowStatus describes the UDP collector configuration.
type NetflowStatus struct {
	Enabled bool `json:"enabled"`
	Port    *int `json:"port"`
}

// CollectorStatus describes telemetry collectors.
type CollectorStatus struct {
	Netflow           NetflowStatus `json:"netflow"`
	HTTPIngestEnabled bool          `json:"httpIngestEnabled"`
}

// AuditSettings is the response of GET/PUT /api/audit/settings.
type AuditSettings struct {
	RetentionDays  int             `json:"retentionDays"`
	CaptureDomains bool            `json:"captureDomains"`
	Collector      CollectorStatus `json:"collector"`
}

// SettingsPatch is the validated patch accepted by UpdateSettings. Nil fields
// were not supplied.
type SettingsPatch struct {
	RetentionDays  *int
	CaptureDomains *bool
}

// TrafficPoint is one bucket in a traffic throughput series (Mbps).
type TrafficPoint struct {
	T    int64   `json:"t"`
	Down float64 `json:"down"`
	Up   float64 `json:"up"`
}

// TrafficSeries is the response shape consumed by the overview handlers.
type TrafficSeries struct {
	Series []TrafficPoint `json:"series"`
	Down   float64        `json:"down"`
	Up     float64        `json:"up"`
}

// RecentActivity summarizes recent flow activity for the overview.
type RecentActivity struct {
	ActiveClients  int `json:"activeClients"`
	ActiveSessions int `json:"activeSessions"`
}

// ExportResult is the rendered CSV export plus metadata headers.
type ExportResult struct {
	CSV       string
	Count     int
	Truncated bool
}

// APIError is a typed error carrying an HTTP status and stable error code.
type APIError struct {
	Status  int
	Code    string
	Message string
	Details any
}

func (e *APIError) Error() string { return e.Message }

func validationError(message string) *APIError {
	return &APIError{Status: 400, Code: "VALIDATION_ERROR", Message: message}
}

func notFoundError(message string) *APIError {
	return &APIError{Status: 404, Code: "NOT_FOUND", Message: message}
}
