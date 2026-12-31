// Package config loads the Vantage runtime configuration from environment variables,
// mirroring server/config.ts defaults and validation.
package config

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"unicode/utf8"

	"vantage/internal/model"
)

// BuiltinDemoPasswords are the only demo credentials advertised by /api/meta.
var BuiltinDemoPasswords = map[string]string{"admin": "admin", "operator": "ops-demo", "viewer": "view-demo"}

type WebAuthnConfig struct {
	Enabled   bool
	RPName    string
	RPID      string
	Origins   []string
	TimeoutMs int
}

type VyosConfig struct {
	APIURL      string
	APIKey      string
	TLSInsecure bool
	AllowHTTP   bool
	Version     string
	Site        string
	TimeoutMs   int
}

type NetflowConfig struct {
	Host           string
	Port           *int
	AllowedSources []string
}

type TailscaleConfig struct {
	Bin       string
	TimeoutMs int
}

type ContainersConfig struct {
	Enabled          bool
	Host             string
	AllowInsecureTCP bool
	TimeoutMs        int
	PluginDir        string
	PublicHost       string
	DefaultBindIP    string
}

type RegistryConfig struct {
	APIURL    string
	TimeoutMs int
}

// AlertsConfig configures alert thresholds, delivery policy and the optional
// environment-configured outbound webhook. Only root-writable API environment
// variables feed this struct; administrators can additionally manage encrypted
// webhook channels persisted in SQLite by the alerts package.
// WebhookSecret is optional and must never be returned by any API or log.
type AlertsConfig struct {
	WebhookURL       string
	WebhookSecret    string
	MinSeverity      string
	MemoryPercent    float64
	DiskPercent      float64
	TemperatureC     float64
	CooldownSeconds  int
	TimeoutMs        int
	IntervalSeconds  int
	RetryBaseSeconds int
	RetryMaxSeconds  int
	MaxAttempts      int
	Instance         string
	// GuardSocket is the guardd API socket used ONLY for the read-only `status`
	// operation. Empty disables direct guard status sampling; the admin socket
	// is never used. Resolved from ALERT_GUARD_SOCKET, then VANTAGE_GUARD_SOCKET,
	// then the default /run/vantage/guardd-api.sock.
	GuardSocket string
}

const defaultAlertGuardSocket = "/run/vantage/guardd-api.sock"

// defaultBackupGuardSocket is guardd's restricted API socket for the admin
// Web backup endpoints. Backups never use the admin socket.
const defaultBackupGuardSocket = "/run/vantage/guardd-api.sock"

// resolveBackupGuardSocket resolves guardd's API socket for the admin-only
// Web backup module from VANTAGE_GUARD_SOCKET. off/disabled/none/direct leave
// the module registered but unavailable; an explicit socket path is used
// as-is (validated by load).
func resolveBackupGuardSocket(env func(string) string) string {
	raw := strings.TrimSpace(env("VANTAGE_GUARD_SOCKET"))
	switch strings.ToLower(raw) {
	case "":
		return defaultBackupGuardSocket
	case "off", "disabled", "none", "direct":
		return ""
	}
	return raw
}

// validSocketPath mirrors the alert socket path validation: an absolute Unix
// or Windows path without whitespace, control characters or ".." segments.
func validSocketPath(socket string) bool {
	if socket == "" || len(socket) > 200 || strings.TrimSpace(socket) != socket || strings.Contains(socket, "..") {
		return false
	}
	for _, r := range socket {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	unixAbs := strings.HasPrefix(socket, "/")
	winAbs := len(socket) >= 3 && ((socket[0] >= 'A' && socket[0] <= 'Z') || (socket[0] >= 'a' && socket[0] <= 'z')) && socket[1] == ':' && (socket[2] == '\\' || socket[2] == '/')
	return unixAbs || winAbs
}

// DefaultAlertsConfig returns the documented alert defaults: disabled webhook,
// warning minimum severity, 90% memory/disk, 80C temperature, 15 minute cooldown.
func DefaultAlertsConfig() AlertsConfig {
	return AlertsConfig{
		MinSeverity:      "warning",
		MemoryPercent:    90,
		DiskPercent:      90,
		TemperatureC:     80,
		CooldownSeconds:  900,
		TimeoutMs:        5000,
		IntervalSeconds:  60,
		RetryBaseSeconds: 5,
		RetryMaxSeconds:  300,
		MaxAttempts:      8,
		GuardSocket:      defaultAlertGuardSocket,
	}
}

// Configured reports whether an outbound webhook URL is set.
func (c AlertsConfig) Configured() bool { return strings.TrimSpace(c.WebhookURL) != "" }

// Validate checks alert configuration bounds and webhook URL safety. HTTPS is
// required except for loopback hosts, which are allowed HTTP for local tests.
func (c AlertsConfig) Validate() error {
	switch c.MinSeverity {
	case "info", "warning", "critical":
	default:
		return errors.New("ALERT_MIN_SEVERITY 仅支持 info、warning 或 critical。")
	}
	if c.MemoryPercent <= 0 || c.MemoryPercent > 100 {
		return errors.New("ALERT_MEMORY_PERCENT 必须在 1–100 之间。")
	}
	if c.DiskPercent <= 0 || c.DiskPercent > 100 {
		return errors.New("ALERT_DISK_PERCENT 必须在 1–100 之间。")
	}
	if c.TemperatureC <= 0 || c.TemperatureC > 200 {
		return errors.New("ALERT_TEMP_C 必须在 1–200 之间。")
	}
	if c.CooldownSeconds < 0 || c.CooldownSeconds > 86400 {
		return errors.New("ALERT_COOLDOWN_SECONDS 必须在 0–86400 之间。")
	}
	if c.TimeoutMs < 500 || c.TimeoutMs > 30000 {
		return errors.New("ALERT_TIMEOUT_MS 必须在 500–30000 之间。")
	}
	if c.IntervalSeconds < 5 || c.IntervalSeconds > 3600 {
		return errors.New("ALERT_INTERVAL_SECONDS 必须在 5–3600 之间。")
	}
	if c.RetryBaseSeconds < 1 || c.RetryBaseSeconds > 300 {
		return errors.New("ALERT_RETRY_BASE_SECONDS 必须在 1–300 之间。")
	}
	if c.RetryMaxSeconds < c.RetryBaseSeconds || c.RetryMaxSeconds > 3600 {
		return errors.New("ALERT_RETRY_MAX_SECONDS 必须不小于 ALERT_RETRY_BASE_SECONDS 且不超过 3600。")
	}
	if c.MaxAttempts < 1 || c.MaxAttempts > 50 {
		return errors.New("ALERT_MAX_ATTEMPTS 必须在 1–50 之间。")
	}
	if socket := c.GuardSocket; socket != "" {
		if len(socket) > 200 || strings.TrimSpace(socket) != socket || strings.Contains(socket, "..") {
			return errors.New("ALERT_GUARD_SOCKET 不是有效的 Unix socket 路径。")
		}
		for _, r := range socket {
			if r < 0x20 || r == 0x7f {
				return errors.New("ALERT_GUARD_SOCKET 不是有效的 Unix socket 路径。")
			}
		}
		unixAbs := strings.HasPrefix(socket, "/")
		winAbs := len(socket) >= 3 && ((socket[0] >= 'A' && socket[0] <= 'Z') || (socket[0] >= 'a' && socket[0] <= 'z')) && socket[1] == ':' && (socket[2] == '\\' || socket[2] == '/')
		if !unixAbs && !winAbs {
			return errors.New("ALERT_GUARD_SOCKET 必须是绝对路径（或 off 禁用）。")
		}
	}
	return validateWebhookURL(c.WebhookURL, "ALERT_WEBHOOK_URL")
}

// ValidateWebhookURL applies the ALERT_WEBHOOK_URL safety rules to an
// admin-managed webhook channel URL: https:// is required except for loopback
// hosts (http:// allowed for local tests), userinfo is rejected and the raw
// URL is bounded to 2048 bytes.
func ValidateWebhookURL(raw string) error { return validateWebhookURL(raw, "Webhook URL") }

func validateWebhookURL(rawURL, label string) error {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil
	}
	if len(rawURL) > 2048 {
		return errors.New(label + " 过长。")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" || parsed.Hostname() == "" {
		return errors.New(label + " 不是有效的 URL。")
	}
	if parsed.User != nil {
		return errors.New(label + " 不得包含用户名或密码，请使用请求签名或查询凭据。")
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
	case "http":
		if !isLoopbackHost(parsed.Hostname()) {
			return errors.New(label + " 必须使用 https://（仅回环地址允许 http:// 用于本地测试）。")
		}
	default:
		return errors.New(label + " 仅支持 https://（回环地址允许 http://）。")
	}
	return nil
}

// resolveAlertGuardSocket picks the read-only guardd API socket: explicit
// ALERT_GUARD_SOCKET wins, then VANTAGE_GUARD_SOCKET when it names a socket,
// then the default. ALERT_GUARD_SOCKET=off/disabled/none (or VANTAGE_GUARD_SOCKET
// =direct/off) disables direct guard status sampling.
func resolveAlertGuardSocket(env func(string) string) string {
	disabled := func(raw string) bool {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "off", "disabled", "none", "direct":
			return true
		}
		return false
	}
	if raw := strings.TrimSpace(env("ALERT_GUARD_SOCKET")); raw != "" {
		if disabled(raw) {
			return ""
		}
		return raw
	}
	if raw := strings.TrimSpace(env("VANTAGE_GUARD_SOCKET")); raw != "" {
		if disabled(raw) {
			return ""
		}
		return raw
	}
	return defaultAlertGuardSocket
}

func parseAlertsConfig(env func(string) string) (AlertsConfig, error) {
	cfg := DefaultAlertsConfig()
	cfg.WebhookURL = strings.TrimSpace(env("ALERT_WEBHOOK_URL"))
	cfg.WebhookSecret = strings.TrimSpace(env("ALERT_WEBHOOK_SECRET"))
	cfg.Instance = strings.TrimSpace(env("ALERT_INSTANCE"))
	cfg.GuardSocket = resolveAlertGuardSocket(env)
	if raw := strings.ToLower(strings.TrimSpace(env("ALERT_MIN_SEVERITY"))); raw != "" {
		cfg.MinSeverity = raw
	}
	parseFloat := func(name string, dst *float64, low, high float64) error {
		raw := strings.TrimSpace(env(name))
		if raw == "" {
			return nil
		}
		value, err := strconv.ParseFloat(raw, 64)
		if err != nil || math.IsNaN(value) || math.IsInf(value, 0) {
			return fmt.Errorf("%s 必须是数字。", name)
		}
		if value < low || value > high {
			return fmt.Errorf("%s 超出允许范围（%.0f–%.0f）。", name, low, high)
		}
		*dst = value
		return nil
	}
	parseInt := func(name string, dst *int, low, high int) error {
		raw := strings.TrimSpace(env(name))
		if raw == "" {
			return nil
		}
		value, err := strconv.Atoi(raw)
		if err != nil {
			return fmt.Errorf("%s 必须是整数。", name)
		}
		if value < low || value > high {
			return fmt.Errorf("%s 超出允许范围（%d–%d）。", name, low, high)
		}
		*dst = value
		return nil
	}
	if err := parseFloat("ALERT_MEMORY_PERCENT", &cfg.MemoryPercent, 1, 100); err != nil {
		return AlertsConfig{}, err
	}
	if err := parseFloat("ALERT_DISK_PERCENT", &cfg.DiskPercent, 1, 100); err != nil {
		return AlertsConfig{}, err
	}
	if err := parseFloat("ALERT_TEMP_C", &cfg.TemperatureC, 1, 200); err != nil {
		return AlertsConfig{}, err
	}
	if err := parseInt("ALERT_COOLDOWN_SECONDS", &cfg.CooldownSeconds, 0, 86400); err != nil {
		return AlertsConfig{}, err
	}
	if err := parseInt("ALERT_TIMEOUT_MS", &cfg.TimeoutMs, 500, 30000); err != nil {
		return AlertsConfig{}, err
	}
	if err := parseInt("ALERT_INTERVAL_SECONDS", &cfg.IntervalSeconds, 5, 3600); err != nil {
		return AlertsConfig{}, err
	}
	if err := parseInt("ALERT_RETRY_BASE_SECONDS", &cfg.RetryBaseSeconds, 1, 300); err != nil {
		return AlertsConfig{}, err
	}
	if err := parseInt("ALERT_RETRY_MAX_SECONDS", &cfg.RetryMaxSeconds, cfg.RetryBaseSeconds, 3600); err != nil {
		return AlertsConfig{}, err
	}
	if err := parseInt("ALERT_MAX_ATTEMPTS", &cfg.MaxAttempts, 1, 50); err != nil {
		return AlertsConfig{}, err
	}
	if err := cfg.Validate(); err != nil {
		return AlertsConfig{}, err
	}
	return cfg, nil
}

type Config struct {
	Mode                      model.OperatingMode
	Product                   string
	Version                   string
	NodeEnv                   string
	Host                      string
	Port                      int
	DataDir                   string
	DBPath                    string
	WebDir                    string
	CookieSecure              bool
	TrustProxy                bool
	CSRFRequireHeader         bool
	SessionTTLHours           int
	// SessionIdleMinutes is the default inactivity timeout (0 disables it); an admin may override it at runtime.
	SessionIdleMinutes        int
	ConfirmSeconds            int
	VantageDataKey            string
	MfaPolicy                 model.MfaPolicy
	WebAuthn                  WebAuthnConfig
	DemoAccounts              []model.DemoAccount
	Simulate                  bool
	SeedFlows                 bool
	AdminUser                 string
	AdminPassword             string
	IngestMaxRecordsPerSecond int
	ExportRateLimitPerMinute  int
	AuditRetentionDays        int
	AuditMaxRows              int
	Vyos                      VyosConfig
	Netflow                   NetflowConfig
	IngestToken               string
	Tailscale                 TailscaleConfig
	Containers                ContainersConfig
	Registry                  RegistryConfig
	Alerts                    AlertsConfig
	// BackupSocket is guardd's restricted API socket used by the admin-only
	// Web backup endpoints (VANTAGE_GUARD_SOCKET). Empty keeps the routes
	// registered but reports backups as unavailable.
	BackupSocket string
}

func (c *Config) IsDemo() bool { return c.Mode == model.ModeDemo }

// DemoSeedFlows lets telemetry read the flag without depending on the field name.
func (c *Config) DemoSeedFlows() bool { return c.SeedFlows }

func envOf(getenv func(string) string) func(string) string {
	if getenv != nil {
		return getenv
	}
	return os.Getenv
}

// Load reads the process environment, preserving the difference between unset and empty values.
func Load() (Config, error) {
	return load(os.LookupEnv, os.Getenv)
}

func LoadFrom(getenv func(string) string) (Config, error) {
	return load(func(key string) (string, bool) {
		v := getenv(key)
		return v, v != ""
	}, getenv)
}

// LoadMap is useful for tests and embeds; only present keys count as set.
func LoadMap(values map[string]string) (Config, error) {
	return load(func(key string) (string, bool) {
		v, ok := values[key]
		return v, ok
	}, func(key string) string { return values[key] })
}

func load(get func(string) (string, bool), getenv func(string) string) (Config, error) {
	env := func(key string) string { v, _ := get(key); return v }
	rawMode := strings.ToLower(strings.TrimSpace(env("VYOS_MODE")))
	if rawMode != "" && rawMode != "demo" && rawMode != "live" && rawMode != "vyos" && rawMode != "production" {
		return Config{}, errors.New("VYOS_MODE 仅支持 demo 或 live，拒绝静默回退到演示模式。")
	}
	mode := model.ModeDemo
	if rawMode == "live" || rawMode == "vyos" || rawMode == "production" {
		mode = model.ModeLive
	}
	cwd, _ := os.Getwd()
	dataDir := env("DATA_DIR")
	if dataDir == "" {
		dataDir = filepath.Join(cwd, "data")
	}
	if abs, err := filepath.Abs(dataDir); err == nil {
		dataDir = abs
	}
	dbPath := env("DB_PATH")
	if dbPath == "" {
		dbPath = filepath.Join(dataDir, "vantage.sqlite")
	}
	nodeEnv := env("NODE_ENV")
	if nodeEnv == "" {
		nodeEnv = "development"
	}
	host := env("HOST")
	if host == "" {
		host = "127.0.0.1"
	}

	demoAccounts := []model.DemoAccount{
		{Username: "admin", Password: orDefault(env("DEMO_ADMIN_PASSWORD"), BuiltinDemoPasswords["admin"]), Role: model.RoleAdmin, DisplayName: "陈默"},
		{Username: "operator", Password: orDefault(env("DEMO_OPERATOR_PASSWORD"), BuiltinDemoPasswords["operator"]), Role: model.RoleOperator, DisplayName: "周奕"},
		{Username: "viewer", Password: orDefault(env("DEMO_VIEWER_PASSWORD"), BuiltinDemoPasswords["viewer"]), Role: model.RoleViewer, DisplayName: "林夏"},
	}
	if mode == model.ModeDemo && !isLoopbackHost(host) && !parseBool(env("DEMO_ALLOW_REMOTE"), false) {
		return Config{}, errors.New("演示模式只允许绑定回环地址；如确需在可信实验网络远程演示，请显式设置 DEMO_ALLOW_REMOTE=true，并使用非默认的演示密码。")
	}
	if mode == model.ModeDemo && !isLoopbackHost(host) {
		for _, account := range demoAccounts {
			if account.Password == BuiltinDemoPasswords[account.Username] {
				return Config{}, errors.New("远程演示模式禁止使用内置默认密码，请先覆盖全部 DEMO_*_PASSWORD。")
			}
		}
	}

	adminPassword := env("DASHBOARD_ADMIN_PASSWORD")
	if err := rejectPlaceholderSecret("DASHBOARD_ADMIN_PASSWORD", adminPassword); err != nil {
		return Config{}, err
	}
	if err := rejectPlaceholderSecret("VYOS_API_KEY", env("VYOS_API_KEY")); err != nil {
		return Config{}, err
	}
	ingestToken := env("INGEST_TOKEN")
	if ingestToken != "" {
		if err := rejectPlaceholderSecret("INGEST_TOKEN", ingestToken); err != nil {
			return Config{}, err
		}
		if len(ingestToken) < 24 {
			return Config{}, errors.New("INGEST_TOKEN 至少需要 24 个字符的高强度随机令牌。")
		}
	}
	if mode == model.ModeLive {
		vyosURL := env("VYOS_API_URL")
		if vyosURL == "" || env("VYOS_API_KEY") == "" {
			return Config{}, errors.New("实时模式需要设置 VYOS_API_URL 与 VYOS_API_KEY。")
		}
		if utf8.RuneCountInString(adminPassword) < 12 {
			return Config{}, errors.New("实时模式需要设置至少 12 位的 DASHBOARD_ADMIN_PASSWORD。")
		}
		u, err := url.Parse(vyosURL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return Config{}, errors.New("VYOS_API_URL 不是有效的 URL。")
		}
		if u.Scheme != "https" && u.Scheme != "http" {
			return Config{}, errors.New("VYOS_API_URL 只支持 https://（或实验环境显式允许的 http://）。")
		}
		if u.Scheme == "http" && !parseBool(env("VYOS_API_ALLOW_HTTP"), false) {
			return Config{}, errors.New("拒绝通过明文 HTTP 连接 VyOS。请使用 HTTPS，或在隔离实验环境设置 VYOS_API_ALLOW_HTTP=true。")
		}
	}

	port := jsInt(env("PORT"), 8787)
	var netflowPort *int
	if raw := env("NETFLOW_PORT"); raw != "" {
		p := jsInt(raw, 0)
		if p < 1 || p > 65535 {
			return Config{}, errors.New("NETFLOW_PORT 必须在 1–65535 之间。")
		}
		netflowPort = &p
	}
	confirmSeconds := clampInt(jsInt(env("CONFIRM_SECONDS"), 90), 1, 600)
	netflowHost := orDefault(env("NETFLOW_HOST"), "127.0.0.1")
	allowedSources := []string{}
	for _, part := range strings.Split(env("NETFLOW_ALLOWED_SOURCES"), ",") {
		if v := strings.TrimSpace(part); v != "" {
			allowedSources = append(allowedSources, v)
		}
	}
	for _, src := range allowedSources {
		if !isIPv4(src) {
			return Config{}, errors.New("NETFLOW_ALLOWED_SOURCES 必须是逗号分隔的 IPv4 地址列表。")
		}
	}
	if netflowPort != nil && strings.Contains(netflowHost, ":") {
		return Config{}, errors.New("NetFlow v5 收集器当前仅支持 IPv4 监听地址，请使用 127.0.0.1 或明确的 IPv4 地址。")
	}
	if netflowPort != nil && !isLoopbackHost(netflowHost) && len(allowedSources) == 0 {
		return Config{}, errors.New("NetFlow 监听非回环地址时必须设置 NETFLOW_ALLOWED_SOURCES，仅接受可信导出器地址。")
	}

	defaultContainerHost := "unix:///run/podman/podman.sock"
	if runtime.GOOS == "windows" {
		defaultContainerHost = "npipe:////./pipe/docker_engine"
	} else if xdg := env("XDG_RUNTIME_DIR"); xdg != "" {
		defaultContainerHost = "unix://" + filepath.ToSlash(filepath.Join(xdg, "podman", "podman.sock"))
	}
	configuredContainerHost := strings.TrimSpace(firstNonEmpty(env("PODMAN_HOST"), env("CONTAINER_HOST"), env("DOCKER_HOST")))
	// Container management is an optional integration, not a prerequisite for the
	// standalone router console. Live mode must explicitly opt in with a dedicated
	// socket; an unset setting never falls through to a rootful host engine.
	containerEnabled := mode != model.ModeLive
	containerHost := ""
	if mode == model.ModeLive {
		switch strings.ToLower(configuredContainerHost) {
		case "", "disabled", "off", "none":
			containerEnabled = false
		case "auto":
			containerEnabled = true
			containerHost = defaultContainerHost
		default:
			containerEnabled = true
			containerHost = configuredContainerHost
		}
	}
	containerAllowInsecure := parseBool(firstNonEmpty(env("CONTAINER_ALLOW_INSECURE_TCP"), env("DOCKER_ALLOW_INSECURE_TCP")), false)
	if containerEnabled && mode == model.ModeLive {
		if strings.HasPrefix(strings.ToLower(containerHost), "tcp://") || strings.HasPrefix(strings.ToLower(containerHost), "http://") {
			normalized := containerHost
			if strings.HasPrefix(strings.ToLower(normalized), "tcp://") {
				normalized = "http://" + normalized[6:]
			}
			endpoint, err := url.Parse(normalized)
			if err != nil || endpoint.Hostname() == "" {
				return Config{}, errors.New("PODMAN_HOST / CONTAINER_HOST 不是有效的 TCP 地址。")
			}
			hostname := strings.ToLower(endpoint.Hostname())
			loopback := hostname == "127.0.0.1" || hostname == "localhost" || hostname == "::1"
			if !loopback && !containerAllowInsecure {
				return Config{}, errors.New("拒绝通过明文 TCP 连接远程容器引擎；仅允许回环地址，或在隔离实验网络显式设置 CONTAINER_ALLOW_INSECURE_TCP=true。")
			}
			if !containerAllowInsecure {
				return Config{}, errors.New("明文 TCP 容器端点需要显式设置 CONTAINER_ALLOW_INSECURE_TCP=true；生产环境请优先使用本机 Podman Unix Socket。")
			}
		} else if !strings.HasPrefix(strings.ToLower(containerHost), "unix://") && !strings.HasPrefix(strings.ToLower(containerHost), "npipe://") {
			return Config{}, errors.New("PODMAN_HOST / CONTAINER_HOST 仅支持 unix://、npipe://，或显式允许的实验性 tcp:// 端点。")
		}
	}
	pluginDir := env("PLUGIN_DIR")
	if pluginDir == "" {
		pluginDir = filepath.Join(cwd, "plugins")
	}
	if abs, err := filepath.Abs(pluginDir); err == nil {
		pluginDir = abs
	}
	publicHost, err := parsePublicHost(env("CONTAINER_PUBLIC_HOST"))
	if err != nil {
		return Config{}, err
	}
	defaultBindIP, err := parseDefaultBindIP(env("CONTAINER_DEFAULT_BIND_IP"))
	if err != nil {
		return Config{}, err
	}
	registryURL := strings.TrimRight(strings.TrimSpace(orDefault(env("DOCKER_HUB_API_URL"), "https://hub.docker.com")), "/")
	registryEndpoint, err := url.Parse(registryURL)
	if err != nil || registryEndpoint.Host == "" || registryEndpoint.User != nil || registryEndpoint.RawQuery != "" || registryEndpoint.Fragment != "" || (registryEndpoint.Scheme != "https" && registryEndpoint.Scheme != "http") {
		return Config{}, errors.New("DOCKER_HUB_API_URL 必须是有效的 Docker Hub 兼容 API 根地址（https，或回环测试 HTTP）。")
	}
	if registryEndpoint.Scheme == "http" {
		registryHost := strings.ToLower(registryEndpoint.Hostname())
		if registryHost != "127.0.0.1" && registryHost != "localhost" && registryHost != "::1" {
			return Config{}, errors.New("DOCKER_HUB_API_URL 仅允许回环地址使用明文 HTTP。")
		}
	}
	registryTimeout := clampInt(jsInt(env("DOCKER_HUB_TIMEOUT_MS"), 8000), 1000, 30000)
	rawPolicy := strings.ToLower(strings.TrimSpace(env("MFA_ENFORCEMENT")))
	if rawPolicy == "" {
		rawPolicy = "optional"
	}
	if !model.IsMfaPolicy(rawPolicy) {
		return Config{}, errors.New("MFA_ENFORCEMENT 仅支持 optional、admins、privileged 或 all。")
	}
	webauthnCfg, err := parseWebAuthnConfig(get, env)
	if err != nil {
		return Config{}, err
	}
	alertsCfg, err := parseAlertsConfig(env)
	if err != nil {
		return Config{}, err
	}
	backupSocket := resolveBackupGuardSocket(env)
	if backupSocket != "" && !validSocketPath(backupSocket) {
		return Config{}, errors.New("VANTAGE_GUARD_SOCKET 不是有效的 Unix socket 绝对路径。")
	}

	cfg := Config{
		Mode:                      mode,
		Product:                   "Vantage",
		Version:                   "0.1.0",
		NodeEnv:                   nodeEnv,
		Host:                      host,
		Port:                      port,
		DataDir:                   dataDir,
		DBPath:                    dbPath,
		WebDir:                    resolveWebDir(env("VANTAGE_WEB_DIR"), cwd),
		CookieSecure:              parseBool(env("COOKIE_SECURE"), false),
		TrustProxy:                parseBool(env("TRUST_PROXY"), false),
		CSRFRequireHeader:         parseBool(env("CSRF_REQUIRE_HEADER"), true),
		SessionTTLHours:           maxInt(1, jsInt(env("SESSION_TTL_HOURS"), 12)),
		SessionIdleMinutes:        clampInt(jsInt(env("SESSION_IDLE_MINUTES"), 30), 0, 1440),
		ConfirmSeconds:            confirmSeconds,
		VantageDataKey:            strings.TrimSpace(env("VANTAGE_DATA_KEY")),
		MfaPolicy:                 model.MfaPolicy(rawPolicy),
		WebAuthn:                  webauthnCfg,
		DemoAccounts:              demoAccounts,
		Simulate:                  parseBool(env("DEMO_SIMULATION"), true),
		SeedFlows:                 parseBool(env("DEMO_SEED_FLOWS"), true),
		AdminUser:                 orDefault(env("DASHBOARD_ADMIN_USER"), "admin"),
		AdminPassword:             adminPassword,
		IngestMaxRecordsPerSecond: clampInt(jsInt(env("INGEST_MAX_RECORDS_PER_SECOND"), 2000), 1, 1000000),
		ExportRateLimitPerMinute:  clampInt(jsInt(env("EXPORT_RATE_LIMIT_PER_MINUTE"), 5), 1, 1000),
		AuditRetentionDays:        clampInt(jsInt(env("AUDIT_RETENTION_DAYS"), 180), 1, 3650),
		AuditMaxRows:              clampInt(jsInt(env("AUDIT_MAX_ROWS"), 200000), 1, 10000000),
		Vyos: VyosConfig{
			APIURL:      env("VYOS_API_URL"),
			APIKey:      env("VYOS_API_KEY"),
			TLSInsecure: parseBool(env("VYOS_TLS_INSECURE"), false),
			AllowHTTP:   parseBool(env("VYOS_API_ALLOW_HTTP"), false),
			Version:     orDefault(env("VYOS_VERSION"), "VyOS 2026.x"),
			Site:        orDefault(env("ROUTER_SITE"), "Edge Network"),
			TimeoutMs:   jsInt(env("VYOS_TIMEOUT_MS"), 15000),
		},
		Netflow:     NetflowConfig{Host: netflowHost, Port: netflowPort, AllowedSources: allowedSources},
		IngestToken: ingestToken,
		Tailscale: TailscaleConfig{
			Bin:       strings.TrimSpace(orDefault(env("TAILSCALE_BIN"), "tailscale")),
			TimeoutMs: clampInt(jsInt(env("TAILSCALE_TIMEOUT_MS"), 6000), 1000, 30000),
		},
		Containers: ContainersConfig{
			Enabled:          containerEnabled,
			Host:             containerHost,
			AllowInsecureTCP: containerAllowInsecure,
			TimeoutMs:        clampInt(jsInt(firstNonEmpty(env("CONTAINER_ENGINE_TIMEOUT_MS"), env("DOCKER_TIMEOUT_MS")), 30000), 1000, 600000),
			PluginDir:        pluginDir,
			PublicHost:       publicHost,
			DefaultBindIP:    defaultBindIP,
		},
		Registry:     RegistryConfig{APIURL: registryURL, TimeoutMs: registryTimeout},
		Alerts:       alertsCfg,
		BackupSocket: backupSocket,
	}
	if cfg.Mode != model.ModeLive {
		cfg.Containers.Host = ""
	}
	if cfg.Alerts.Instance == "" {
		cfg.Alerts.Instance = cfg.Vyos.Site
	}
	return cfg, nil
}

// resolveWebDir picks, in order: VANTAGE_WEB_DIR, ./dist, a dist beside the executable,
// /config/vantage/web, and finally ./dist.
func resolveWebDir(configured, cwd string) string {
	if configured = strings.TrimSpace(configured); configured != "" {
		if abs, err := filepath.Abs(configured); err == nil {
			return abs
		}
		return configured
	}
	candidates := []string{filepath.Join(cwd, "dist")}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(dir, "dist"),
			filepath.Join(dir, "..", "dist"),
			filepath.Join(dir, "..", "..", "dist"),
			filepath.Join(dir, "..", "..", "..", "dist"),
			filepath.Join(dir, "..", "..", "..", "..", "dist"),
		)
	}
	candidates = append(candidates, filepath.Join(string(filepath.Separator), "config", "vantage", "web"))
	for _, dir := range candidates {
		if info, err := os.Stat(filepath.Join(dir, "index.html")); err == nil && !info.IsDir() {
			if abs, err := filepath.Abs(dir); err == nil {
				return abs
			}
			return dir
		}
	}
	return filepath.Join(cwd, "dist")
}

const (
	defaultWebAuthnOrigins = "http://localhost:8787,http://localhost:8799"
	rpIDPattern            = `^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`
)

var rpIDRegexp = regexp.MustCompile(rpIDPattern)

func parseWebAuthnConfig(get func(string) (string, bool), env func(string) string) (WebAuthnConfig, error) {
	enabled := parseBool(env("WEBAUTHN_ENABLED"), true)
	rpName := strings.TrimSpace(env("WEBAUTHN_RP_NAME"))
	if rpName == "" {
		rpName = "Vantage"
	}
	rawRPID := strings.TrimSpace(env("WEBAUTHN_RP_ID"))
	if rawRPID == "" {
		rawRPID = "localhost"
	}
	rpID := strings.ToLower(rawRPID)
	rawOrigins, present := get("WEBAUTHN_ORIGINS")
	if !present {
		rawOrigins = defaultWebAuthnOrigins
	}
	origins := []string{}
	for _, part := range strings.Split(rawOrigins, ",") {
		if v := strings.TrimSpace(part); v != "" {
			origins = append(origins, v)
		}
	}
	timeoutMs := clampInt(jsInt(env("WEBAUTHN_TIMEOUT_MS"), 60000), 10000, 300000)
	cfg := WebAuthnConfig{Enabled: enabled, RPName: rpName, RPID: rpID, Origins: origins, TimeoutMs: timeoutMs}
	if !enabled {
		return cfg, nil
	}
	if utf8.RuneCountInString(rpName) > 100 || strings.ContainsAny(rpName, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x7f") {
		return cfg, errors.New("WEBAUTHN_RP_NAME 必须是 1–100 个字符且不能包含控制字符。")
	}
	if len(rawRPID) > 253 || strings.ContainsAny(rawRPID, " \t\r\n\x00\x7f") || strings.Contains(rawRPID, "://") || strings.ContainsAny(rawRPID, "/:?#@\\") || !rpIDRegexp.MatchString(rpID) {
		return cfg, errors.New("WEBAUTHN_RP_ID 必须是有效的主机名（例如 localhost 或 console.example.com），不能包含协议、端口、路径或空白。")
	}
	if len(origins) == 0 {
		return cfg, errors.New("WEBAUTHN_ORIGINS 至少需要配置一个 http(s) 来源，例如 http://localhost:8787。")
	}
	for _, origin := range origins {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return cfg, fmt.Errorf("WEBAUTHN_ORIGINS 包含无效的来源：%s", origin)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return cfg, errors.New("WEBAUTHN_ORIGINS 仅支持 http:// 或 https:// 来源。")
		}
		if u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || origin != u.Scheme+"://"+u.Host {
			return cfg, errors.New("WEBAUTHN_ORIGINS 每项必须是纯来源（scheme://host[:port]），不能包含路径、查询参数、片段、凭据或末尾斜杠。")
		}
	}
	return cfg, nil
}

var placeholderPrefixes = []string{"replace-with-", "generate-a-long-", "use-a-long-"}

func looksLikePlaceholderSecret(value string) bool {
	normalized := strings.ToLower(strings.TrimSpace(value))
	switch normalized {
	case "generate-a-long-random-token", "replace-with-a-long-random-api-key", "use-a-long-random-password-here", "changeme":
		return true
	}
	for _, prefix := range placeholderPrefixes {
		if strings.HasPrefix(normalized, prefix) {
			return true
		}
	}
	if strings.HasPrefix(normalized, "change-me") || strings.HasPrefix(normalized, "change-this-") {
		return true
	}
	if len(normalized) >= 2 && strings.HasPrefix(normalized, "<") && strings.HasSuffix(normalized, ">") {
		return true
	}
	if strings.HasPrefix(normalized, "your_") || strings.HasPrefix(normalized, "your-") || strings.HasPrefix(normalized, "my_") || strings.HasPrefix(normalized, "my-") {
		for _, suffix := range []string{"_here", "-here", "_password", "-password", "_passwd", "-passwd", "_secret", "-secret", "_token", "-token", "_api_key", "-api-key", "_apikey", "-apikey"} {
			if strings.HasSuffix(normalized, suffix) {
				return true
			}
		}
	}
	return false
}

func rejectPlaceholderSecret(envName, value string) error {
	if value != "" && looksLikePlaceholderSecret(value) {
		return fmt.Errorf("%s 仍是公开的示例占位值，请替换为高强度随机密钥后再启动。", envName)
	}
	return nil
}

func parsePublicHost(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if len(raw) > 253 || raw != strings.TrimSpace(raw) {
		return "", errors.New("CONTAINER_PUBLIC_HOST 必须是纯主机名或 IPv4 地址，不能包含协议、路径、端口、空白或控制字符。")
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("CONTAINER_PUBLIC_HOST 必须是纯主机名或 IPv4 地址，不能包含协议、路径、端口、空白或控制字符。")
		}
	}
	if raw != strings.ToLower(raw) {
		return "", errors.New("CONTAINER_PUBLIC_HOST 必须使用小写主机名或 IPv4 地址。")
	}
	if strings.Contains(raw, "://") || strings.Contains(raw, "/") || strings.Contains(raw, ":") {
		return "", errors.New("CONTAINER_PUBLIC_HOST 不能包含协议、路径或端口，请只填写主机名或 IPv4 地址。")
	}
	ip := net.ParseIP(raw)
	if ip != nil && ip.To4() != nil && strings.Count(raw, ".") == 3 {
		return raw, nil
	}
	if regexp.MustCompile(`^[0-9.]+$`).MatchString(raw) {
		return "", errors.New("CONTAINER_PUBLIC_HOST 不是有效的 IPv4 地址。")
	}
	if !rpIDRegexp.MatchString(raw) {
		return "", errors.New("CONTAINER_PUBLIC_HOST 不是有效的 DNS 主机名。")
	}
	return raw, nil
}

func parseDefaultBindIP(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		value = "127.0.0.1"
	}
	ip := net.ParseIP(value)
	if ip == nil || ip.To4() == nil || strings.Contains(value, ":") {
		return "", errors.New("CONTAINER_DEFAULT_BIND_IP 必须是有效的 IPv4 地址（推荐 127.0.0.1）。")
	}
	parts := strings.Split(value, ".")
	octets := make([]int, 4)
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return "", errors.New("CONTAINER_DEFAULT_BIND_IP 必须是有效的 IPv4 地址（推荐 127.0.0.1）。")
		}
		octets[i] = n
	}
	first := octets[0]
	if first == 0 && !(octets[1] == 0 && octets[2] == 0 && octets[3] == 0) {
		return "", errors.New("CONTAINER_DEFAULT_BIND_IP 不能使用 0.0.0.0/8 中的非全零地址；请使用 127.0.0.1、指定内网 IPv4 或显式 0.0.0.0。")
	}
	if first >= 224 {
		return "", errors.New("CONTAINER_DEFAULT_BIND_IP 不能是组播、广播或保留段地址；请使用 127.0.0.1、指定内网 IPv4 或显式 0.0.0.0。")
	}
	return value, nil
}

func isIPv4(value string) bool {
	ip := net.ParseIP(value)
	return ip != nil && ip.To4() != nil && strings.Count(value, ".") == 3 && !strings.Contains(value, ":")
}

func isLoopbackHost(host string) bool {
	value := strings.ToLower(strings.TrimSpace(host))
	value = strings.TrimPrefix(value, "[")
	value = strings.TrimSuffix(value, "]")
	if value == "localhost" || value == "::1" || value == "0:0:0:0:0:0:0:1" {
		return true
	}
	ip := net.ParseIP(value)
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		return v4[0] == 127
	}
	return ip.Equal(net.IPv6loopback)
}

func parseBool(value string, fallback bool) bool {
	if value == "" {
		return fallback
	}
	switch strings.ToLower(value) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// jsInt mimics Number.parseInt(value, 10) followed by Number.isFinite.
func jsInt(value string, fallback int) int {
	s := strings.TrimLeft(value, " \t\r\n\v\f")
	sign := ""
	if strings.HasPrefix(s, "-") || strings.HasPrefix(s, "+") {
		sign = s[:1]
		s = s[1:]
	}
	end := 0
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	if end == 0 {
		return fallback
	}
	n, err := strconv.Atoi(sign + s[:end])
	if err != nil {
		return fallback
	}
	return n
}

func clampInt(v, low, high int) int {
	if v < low {
		return low
	}
	if v > high {
		return high
	}
	return v
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func orDefault(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// JsNumberToInt is exported for modules that need the same tolerant integer parsing.
func JsNumberToInt(value string, fallback int) int {
	if math.IsNaN(0) {
		return fallback
	}
	return jsInt(value, fallback)
}
