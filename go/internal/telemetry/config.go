package telemetry

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

// Defaults mirrored from the Node configuration.
const (
	DefaultNetFlowHost      = "127.0.0.1"
	DefaultIngestMaxRecords = 2000
	DefaultSeedFlowCount    = 1400
	MinIngestTokenLength    = 24
)

// Config holds telemetry-specific settings. Core configuration can populate it
// directly or via LoadConfigFromEnv.
type Config struct {
	// Mode is "demo" or "live" (vyos/production are treated as live). Demo mode
	// enables seeded and simulated traffic when the flags below are set.
	Mode                      string
	NetFlowHost               string
	NetFlowPort               *int
	NetFlowAllowedSources     []string
	IngestToken               string
	IngestMaxRecordsPerSecond int
	DemoSeedFlows             bool
	DemoSimulation            bool
	SeedFlowCount             int
}

// IsDemo reports whether demo seeding/simulation should run.
func (c Config) IsDemo() bool {
	mode := strings.ToLower(strings.TrimSpace(c.Mode))
	return mode == "" || mode == "demo"
}

func (c Config) withDefaults() Config {
	if strings.TrimSpace(c.Mode) == "" {
		c.Mode = "demo"
	}
	if strings.TrimSpace(c.NetFlowHost) == "" {
		c.NetFlowHost = DefaultNetFlowHost
	}
	if c.IngestMaxRecordsPerSecond <= 0 {
		c.IngestMaxRecordsPerSecond = DefaultIngestMaxRecords
	}
	if c.SeedFlowCount <= 0 {
		c.SeedFlowCount = DefaultSeedFlowCount
	}
	c.NetFlowAllowedSources = append([]string{}, c.NetFlowAllowedSources...)
	return c
}

func envBool(value string, fallback bool) bool {
	if value == "" {
		return fallback
	}
	switch strings.ToLower(value) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func envInt(value string, fallback int) int {
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return fallback
	}
	return parsed
}

func clampInt(value, min, max int) int {
	if value < min {
		return min
	}
	if value > max {
		return max
	}
	return value
}

var placeholderSecrets = map[string]bool{
	"generate-a-long-random-token":       true,
	"replace-with-a-long-random-api-key": true,
	"use-a-long-random-password-here":    true,
}

func looksLikePlaceholderSecret(value string) bool {
	normalized := strings.ToLower(strings.TrimSpace(value))
	if placeholderSecrets[normalized] {
		return true
	}
	for _, prefix := range []string{"replace-with-", "generate-a-long-", "use-a-long-", "change-me", "change-this-"} {
		if strings.HasPrefix(normalized, prefix) {
			return true
		}
	}
	if normalized == "changeme" {
		return true
	}
	if len(normalized) >= 2 && strings.HasPrefix(normalized, "<") && strings.HasSuffix(normalized, ">") {
		return true
	}
	for _, prefix := range []string{"your_", "your-", "my_", "my-"} {
		if !strings.HasPrefix(normalized, prefix) {
			continue
		}
		for _, suffix := range []string{"_here", "-here", "_password", "-password", "_passwd", "_secret", "_token", "_api_key", "_api-key", "-api-key"} {
			if strings.HasSuffix(normalized, suffix) {
				return true
			}
		}
	}
	return false
}

// ParseNetFlowAllowedSources validates a comma-separated IPv4 allowlist.
func ParseNetFlowAllowedSources(raw string) ([]string, error) {
	sources := make([]string, 0)
	for _, part := range strings.Split(raw, ",") {
		value := strings.TrimSpace(part)
		if value == "" {
			continue
		}
		ip := net.ParseIP(value)
		if ip == nil || ip.To4() == nil || strings.Contains(value, ":") {
			return nil, errors.New("NETFLOW_ALLOWED_SOURCES 必须是逗号分隔的 IPv4 地址列表。")
		}
		sources = append(sources, value)
	}
	return sources, nil
}

func isLoopbackHost(host string) bool {
	value := strings.ToLower(strings.TrimSpace(host))
	value = strings.TrimPrefix(strings.TrimSuffix(value, "]"), "[")
	if value == "localhost" || value == "::1" || value == "0:0:0:0:0:0:0:1" {
		return true
	}
	ip := net.ParseIP(value)
	return ip != nil && ip.IsLoopback()
}

// LoadConfigFromEnv reads and validates the telemetry environment variables:
// VYOS_MODE, DEMO_SIMULATION, DEMO_SEED_FLOWS, DEMO_SEED_FLOW_COUNT (optional),
// NETFLOW_HOST, NETFLOW_PORT, NETFLOW_ALLOWED_SOURCES, INGEST_TOKEN and
// INGEST_MAX_RECORDS_PER_SECOND.
func LoadConfigFromEnv(getenv func(string) string) (Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	cfg := Config{}

	rawMode := strings.ToLower(strings.TrimSpace(getenv("VYOS_MODE")))
	if rawMode != "" && rawMode != "demo" && rawMode != "live" && rawMode != "vyos" && rawMode != "production" {
		return Config{}, errors.New("VYOS_MODE 仅支持 demo 或 live，拒绝静默回退到演示模式。")
	}
	if rawMode == "" {
		rawMode = "demo"
	}
	cfg.Mode = rawMode
	cfg.DemoSimulation = envBool(getenv("DEMO_SIMULATION"), true)
	cfg.DemoSeedFlows = envBool(getenv("DEMO_SEED_FLOWS"), true)
	cfg.SeedFlowCount = envInt(getenv("DEMO_SEED_FLOW_COUNT"), DefaultSeedFlowCount)
	if cfg.SeedFlowCount <= 0 {
		cfg.SeedFlowCount = DefaultSeedFlowCount
	}

	cfg.IngestToken = getenv("INGEST_TOKEN")
	if cfg.IngestToken != "" {
		if looksLikePlaceholderSecret(cfg.IngestToken) {
			return Config{}, errors.New("INGEST_TOKEN 仍是公开的示例占位值，请替换为高强度随机密钥后再启动。")
		}
		if len(cfg.IngestToken) < MinIngestTokenLength {
			return Config{}, errors.New("INGEST_TOKEN 至少需要 24 个字符的高强度随机令牌。")
		}
	}

	cfg.NetFlowHost = getenv("NETFLOW_HOST")
	if cfg.NetFlowHost == "" {
		cfg.NetFlowHost = DefaultNetFlowHost
	}
	if rawPort := getenv("NETFLOW_PORT"); rawPort != "" {
		port, err := strconv.Atoi(strings.TrimSpace(rawPort))
		if err != nil || port < 1 || port > 65535 {
			return Config{}, errors.New("NETFLOW_PORT 必须在 1–65535 之间。")
		}
		cfg.NetFlowPort = &port
	}
	allowed, err := ParseNetFlowAllowedSources(getenv("NETFLOW_ALLOWED_SOURCES"))
	if err != nil {
		return Config{}, err
	}
	cfg.NetFlowAllowedSources = allowed
	if cfg.NetFlowPort != nil && strings.Contains(cfg.NetFlowHost, ":") {
		return Config{}, errors.New("NetFlow v5 收集器当前仅支持 IPv4 监听地址，请使用 127.0.0.1 或明确的 IPv4 地址。")
	}
	if cfg.NetFlowPort != nil && !isLoopbackHost(cfg.NetFlowHost) {
		if ip := net.ParseIP(cfg.NetFlowHost); ip == nil || ip.To4() == nil {
			return Config{}, fmt.Errorf("NETFLOW_HOST 必须是有效的 IPv4 地址：%s", cfg.NetFlowHost)
		}
		if len(allowed) == 0 {
			return Config{}, errors.New("NetFlow 监听非回环地址时必须设置 NETFLOW_ALLOWED_SOURCES，仅接受可信导出器地址。")
		}
	}

	cfg.IngestMaxRecordsPerSecond = clampInt(envInt(getenv("INGEST_MAX_RECORDS_PER_SECOND"), DefaultIngestMaxRecords), 1, 1_000_000)
	return cfg, nil
}
