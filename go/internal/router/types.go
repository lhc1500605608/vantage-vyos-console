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

type OverviewData struct {
	Mode         string                  `json:"mode"`
	GeneratedAt  int64                   `json:"generatedAt"`
	Router       RouterMeta              `json:"router"`
	Traffic      TrafficData             `json:"traffic"`
	Stats        OverviewStats           `json:"stats"`
	Health       changes.HealthData      `json:"health"`
	Interfaces   []changes.InterfaceInfo `json:"interfaces"`
	TopApps      []changes.AppUsage      `json:"topApps"`
	RecentEvents []changes.SecurityEvent `json:"recentEvents"`
	Collector    CollectorInfo           `json:"collector"`
}

type RouteData struct {
	Mode    string                `json:"mode"`
	Routes  []changes.StaticRoute `json:"routes"`
	Notices []string              `json:"notices,omitempty"`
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

type NatData struct {
	Mode       string             `json:"mode"`
	Rules      []changes.NatRule  `json:"rules"`
	Masquerade changes.Masquerade `json:"masquerade"`
	Notices    []string           `json:"notices,omitempty"`
}

type ClientData struct {
	Mode           string                 `json:"mode"`
	Clients        []changes.ClientDevice `json:"clients"`
	QuarantinedIDs []string               `json:"quarantinedIds"`
	Notices        []string               `json:"notices,omitempty"`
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
	Mode     string             `json:"mode"`
	Router   RouterMeta         `json:"router"`
	Health   changes.HealthData `json:"health"`
	Services []ServiceStatus    `json:"services"`
	Storage  StorageInfo        `json:"storage"`
	Notices  []string           `json:"notices,omitempty"`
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
