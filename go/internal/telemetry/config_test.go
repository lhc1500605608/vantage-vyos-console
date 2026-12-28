package telemetry

import (
	"reflect"
	"strings"
	"testing"

	"vantage/internal/config"
	"vantage/internal/model"
)

func envMap(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func TestLoadConfigFromEnvDefaults(t *testing.T) {
	cfg, err := LoadConfigFromEnv(envMap(map[string]string{}))
	if err != nil {
		t.Fatalf("load defaults: %v", err)
	}
	if cfg.Mode != "demo" || !cfg.IsDemo() {
		t.Errorf("mode=%q demo=%v", cfg.Mode, cfg.IsDemo())
	}
	if !cfg.DemoSimulation || !cfg.DemoSeedFlows || cfg.SeedFlowCount != 1400 {
		t.Errorf("demo defaults wrong: %+v", cfg)
	}
	if cfg.NetFlowHost != "127.0.0.1" || cfg.NetFlowPort != nil || len(cfg.NetFlowAllowedSources) != 0 {
		t.Errorf("netflow defaults wrong: %+v", cfg)
	}
	if cfg.IngestToken != "" || cfg.IngestMaxRecordsPerSecond != 2000 {
		t.Errorf("ingest defaults wrong: %+v", cfg)
	}
}

func TestLoadConfigFromEnvValidValues(t *testing.T) {
	token := strings.Repeat("a1B2", 8) // 32 chars
	cfg, err := LoadConfigFromEnv(envMap(map[string]string{
		"VYOS_MODE":                     "live",
		"DEMO_SIMULATION":               "no",
		"DEMO_SEED_FLOWS":               "off",
		"DEMO_SEED_FLOW_COUNT":          "250",
		"NETFLOW_HOST":                  "0.0.0.0",
		"NETFLOW_PORT":                  "2055",
		"NETFLOW_ALLOWED_SOURCES":       " 192.0.2.10 , 192.0.2.11 ,",
		"INGEST_TOKEN":                  token,
		"INGEST_MAX_RECORDS_PER_SECOND": "3000",
	}))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Mode != "live" || cfg.IsDemo() {
		t.Errorf("mode=%q demo=%v", cfg.Mode, cfg.IsDemo())
	}
	if cfg.DemoSimulation || cfg.DemoSeedFlows || cfg.SeedFlowCount != 250 {
		t.Errorf("demo override wrong: %+v", cfg)
	}
	if cfg.NetFlowHost != "0.0.0.0" || cfg.NetFlowPort == nil || *cfg.NetFlowPort != 2055 {
		t.Errorf("netflow config wrong: %+v", cfg)
	}
	if !reflect.DeepEqual(cfg.NetFlowAllowedSources, []string{"192.0.2.10", "192.0.2.11"}) {
		t.Errorf("allowed sources=%v", cfg.NetFlowAllowedSources)
	}
	if cfg.IngestToken != token || cfg.IngestMaxRecordsPerSecond != 3000 {
		t.Errorf("ingest config wrong: %+v", cfg)
	}

	// "localhost" and loopback IPv4 are accepted without an allowlist.
	for _, host := range []string{"localhost", "127.0.0.1", "127.0.0.2"} {
		cfg, err := LoadConfigFromEnv(envMap(map[string]string{"NETFLOW_PORT": "2055", "NETFLOW_HOST": host}))
		if err != nil {
			t.Errorf("loopback host %q should be accepted: %v", host, err)
		}
		if cfg.NetFlowPort == nil || *cfg.NetFlowPort != 2055 {
			t.Errorf("host %q port not set", host)
		}
	}
	// All documented mode aliases are accepted; live aliases are not demo.
	for _, mode := range []string{"demo", "live", "vyos", "production", " DEMO "} {
		cfg, err := LoadConfigFromEnv(envMap(map[string]string{"VYOS_MODE": mode}))
		if err != nil {
			t.Errorf("mode %q rejected: %v", mode, err)
		}
		if (strings.TrimSpace(strings.ToLower(mode)) == "demo") != cfg.IsDemo() {
			t.Errorf("mode %q demo=%v", mode, cfg.IsDemo())
		}
	}
	// Rate limits clamp into [1, 1_000_000]; invalid text uses the default.
	limitCases := map[string]int{"0": 1, "-5": 1, "99999999": 1_000_000, "abc": 2000, "": 2000}
	for raw, want := range limitCases {
		cfg, err := LoadConfigFromEnv(envMap(map[string]string{"INGEST_MAX_RECORDS_PER_SECOND": raw}))
		if err != nil || cfg.IngestMaxRecordsPerSecond != want {
			t.Errorf("limit %q -> %d (err %v), want %d", raw, cfg.IngestMaxRecordsPerSecond, err, want)
		}
	}
}

func TestLoadConfigFromEnvRejectsUnsafeValues(t *testing.T) {
	validToken := strings.Repeat("x", 24)
	cases := map[string]map[string]string{
		"unknown mode":              {"VYOS_MODE": "staging"},
		"short token":               {"INGEST_TOKEN": strings.Repeat("x", 23)},
		"placeholder token":         {"INGEST_TOKEN": "generate-a-long-random-token"},
		"placeholder token padded":  {"INGEST_TOKEN": "  Replace-With-a-long-secret  "},
		"placeholder env template":  {"INGEST_TOKEN": "<your-ingest-token-here>"},
		"port zero":                 {"NETFLOW_PORT": "0"},
		"port too large":            {"NETFLOW_PORT": "65536"},
		"port not numeric":          {"NETFLOW_PORT": "abc"},
		"allowed source hostname":   {"NETFLOW_ALLOWED_SOURCES": "router.example"},
		"allowed source ipv6":       {"NETFLOW_ALLOWED_SOURCES": "2001:db8::1"},
		"allowed source invalid":    {"NETFLOW_ALLOWED_SOURCES": "192.0.2.999"},
		"ipv6 listen host":          {"NETFLOW_PORT": "2055", "NETFLOW_HOST": "::1"},
		"non-loopback no allowlist": {"NETFLOW_PORT": "2055", "NETFLOW_HOST": "0.0.0.0"},
		"non-loopback invalid host": {"NETFLOW_PORT": "2055", "NETFLOW_HOST": "not-an-ip", "NETFLOW_ALLOWED_SOURCES": "192.0.2.10"},
	}
	for name, env := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadConfigFromEnv(envMap(env)); err == nil {
				t.Fatal("expected configuration error")
			}
		})
	}
	// A valid 24-char token is accepted.
	if _, err := LoadConfigFromEnv(envMap(map[string]string{"INGEST_TOKEN": validToken})); err != nil {
		t.Errorf("24-char token rejected: %v", err)
	}
}

func TestConfigFromCore(t *testing.T) {
	port := 2055
	coreCfg := &config.Config{
		Mode:                      model.ModeDemo,
		Netflow:                   config.NetflowConfig{Host: "127.0.0.1", Port: &port, AllowedSources: []string{"127.0.0.1"}},
		IngestToken:               "0123456789abcdefghijklmnop",
		IngestMaxRecordsPerSecond: 1234,
		SeedFlows:                 true,
		Simulate:                  true,
	}
	got := ConfigFromCore(coreCfg)
	want := Config{
		Mode: "demo", NetFlowHost: "127.0.0.1", NetFlowPort: &port, NetFlowAllowedSources: []string{"127.0.0.1"},
		IngestToken: "0123456789abcdefghijklmnop", IngestMaxRecordsPerSecond: 1234, DemoSeedFlows: true, DemoSimulation: true,
	}
	if got.Mode != want.Mode || got.NetFlowHost != want.NetFlowHost || got.NetFlowPort == nil || *got.NetFlowPort != 2055 ||
		!reflect.DeepEqual(got.NetFlowAllowedSources, want.NetFlowAllowedSources) || got.IngestToken != want.IngestToken ||
		got.IngestMaxRecordsPerSecond != 1234 || got.DemoSeedFlows != true || got.DemoSimulation != true {
		t.Errorf("ConfigFromCore=%+v, want %+v", got, want)
	}
	if (ConfigFromCore(nil)).IsDemo() != true {
		t.Error("nil core config should yield zero telemetry config")
	}
	liveCfg := &config.Config{Mode: model.ModeLive, SeedFlows: false, Simulate: false}
	if got := ConfigFromCore(liveCfg); got.IsDemo() || got.DemoSeedFlows || got.DemoSimulation {
		t.Errorf("live adaptation wrong: %+v", got)
	}
}

func TestConfigIsDemoAndWithDefaults(t *testing.T) {
	cases := map[string]bool{"": true, "demo": true, "Demo": true, "live": false, "production": false, "vyos": false}
	for mode, want := range cases {
		if got := (Config{Mode: mode}).IsDemo(); got != want {
			t.Errorf("IsDemo(%q)=%v, want %v", mode, got, want)
		}
	}
	cfg := (Config{}).withDefaults()
	if cfg.Mode != "demo" || cfg.NetFlowHost != "127.0.0.1" || cfg.IngestMaxRecordsPerSecond != 2000 || cfg.SeedFlowCount != 1400 || cfg.NetFlowAllowedSources == nil {
		t.Errorf("withDefaults wrong: %+v", cfg)
	}
	if cfg.DemoSeedFlows || cfg.DemoSimulation {
		t.Errorf("withDefaults must not invent true booleans: %+v", cfg)
	}
}
