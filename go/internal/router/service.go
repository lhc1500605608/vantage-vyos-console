package router

import (
	"context"
	"encoding/json"

	"vantage/internal/changes"
)

// Service is the router surface consumed by the HTTP handlers. It is a superset
// of changes.Router: *DemoService and *LiveService implement both.
type Service interface {
	Mode() string
	RouterName() string
	Overview(ctx context.Context, rangeStr string) (*OverviewData, error)
	Interfaces(ctx context.Context) ([]InterfaceInfo, error)
	Routes(ctx context.Context) (*RouteData, error)
	Wan(ctx context.Context) (*WanData, error)
	Firewall(ctx context.Context) (*FirewallData, error)
	Nat(ctx context.Context) (*NatData, error)
	Clients(ctx context.Context) (*ClientData, error)
	DHCP(ctx context.Context) (*DhcpData, error)
	WireGuard(ctx context.Context) (*WireGuardData, error)
	Security(ctx context.Context) (*SecurityData, error)
	Conntrack(ctx context.Context) (*ConntrackData, error)
	System(ctx context.Context) (*SystemData, error)
	ConfigText(ctx context.Context) (string, error)
	Search(ctx context.Context, query string) (*SearchResults, error)
	PrepareChange(ctx context.Context, input json.RawMessage) (*changes.PreparedChange, error)
	ApplyChange(ctx context.Context, change *changes.StoredChange) (changes.ApplyResult, error)
	ConfirmChange(ctx context.Context, change *changes.StoredChange) ([]string, error)
	RevertChange(ctx context.Context, change *changes.StoredChange, snapshot *string) error
	ResolveEvent(ctx context.Context, id string, resolved bool) error
}

var (
	_ Service        = (*DemoService)(nil)
	_ changes.Router = (*DemoService)(nil)
)
