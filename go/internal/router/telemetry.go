package router

import (
	"context"

	"vantage/internal/telemetry"
)

// Telemetry is the read-only view of the flow-audit service the router needs
// for overview stats, top apps, search and system storage figures.
// *telemetry.Service satisfies it directly.
type Telemetry interface {
	Insights(ctx context.Context, rangeInput string) (telemetry.FlowInsights, error)
	RecentActivity(ctx context.Context) (telemetry.RecentActivity, error)
	TrafficSeries(ctx context.Context, rangeInput string) (telemetry.TrafficSeries, error)
	CountFlows(ctx context.Context) (int64, error)
	Settings(ctx context.Context) (telemetry.AuditSettings, error)
	QueryFlows(ctx context.Context, query telemetry.FlowQuery) (telemetry.FlowPage, error)
}

// NoTelemetry is a zero-valued telemetry source used when flow auditing is
// disabled or not wired (standalone tests, minimal demo deployments).
type NoTelemetry struct{}

func (NoTelemetry) Insights(context.Context, string) (telemetry.FlowInsights, error) {
	return telemetry.FlowInsights{
		Apps:       []telemetry.AppInsight{},
		Categories: []telemetry.CategoryInsight{},
		TopDomains: []telemetry.DomainInsight{},
		TopClients: []telemetry.ClientInsight{},
	}, nil
}

func (NoTelemetry) RecentActivity(context.Context) (telemetry.RecentActivity, error) {
	return telemetry.RecentActivity{}, nil
}

func (NoTelemetry) TrafficSeries(context.Context, string) (telemetry.TrafficSeries, error) {
	return telemetry.TrafficSeries{Series: []telemetry.TrafficPoint{}}, nil
}

func (NoTelemetry) CountFlows(context.Context) (int64, error) { return 0, nil }

func (NoTelemetry) Settings(context.Context) (telemetry.AuditSettings, error) {
	return telemetry.AuditSettings{RetentionDays: 30, CaptureDomains: true}, nil
}

func (NoTelemetry) QueryFlows(context.Context, telemetry.FlowQuery) (telemetry.FlowPage, error) {
	return telemetry.FlowPage{Items: []telemetry.Flow{}}, nil
}

func telemetryOrNoop(t Telemetry) Telemetry {
	if t == nil {
		return NoTelemetry{}
	}
	return t
}
