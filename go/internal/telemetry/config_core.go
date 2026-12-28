package telemetry

import "vantage/internal/config"

// ConfigFromCore adapts the core application configuration (already validated
// and env-loaded by internal/config) to telemetry settings. It keeps Mode,
// NetFlow, ingestion and demo seed/simulation flags in sync with the server.
func ConfigFromCore(cfg *config.Config) Config {
	if cfg == nil {
		return Config{}
	}
	return Config{
		Mode:                      string(cfg.Mode),
		NetFlowHost:               cfg.Netflow.Host,
		NetFlowPort:               cfg.Netflow.Port,
		NetFlowAllowedSources:     cfg.Netflow.AllowedSources,
		IngestToken:               cfg.IngestToken,
		IngestMaxRecordsPerSecond: cfg.IngestMaxRecordsPerSecond,
		DemoSeedFlows:             cfg.SeedFlows,
		DemoSimulation:            cfg.Simulate,
	}
}
