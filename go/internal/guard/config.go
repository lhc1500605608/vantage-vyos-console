package guard

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultStateDir       = "/config/vantage/guardd"
	DefaultRuntimeDir     = "/run/vantage"
	DefaultAdminSocket    = "/run/vantage/guardd-admin.sock"
	DefaultAPISocket      = "/run/vantage/guardd-api.sock"
	DefaultInterface      = "eth0"
	DefaultConfirmMinute  = 2
	DefaultProbation      = 40 * time.Second
	DefaultProbeInterval  = 3 * time.Second
	DefaultFailThreshold  = 5
	DefaultProbeTimeout   = 1500 * time.Millisecond
	DefaultVerifyTimeout  = 8 * time.Second
	DefaultRetryDelay     = 300 * time.Millisecond
	DefaultMaxRollbacks   = 2
	DefaultCommandTimeout = 30 * time.Second
)

var interfacePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,62}$`)

type Config struct {
	StateDir        string
	AdminSocket     string
	APISocket       string
	RuntimeDir      string
	Interface       string
	ManagementIPs   []string
	ManagementPorts []int
	Gateway         string

	ConfirmMinutes      int
	Probation           time.Duration
	ProbeInterval       time.Duration
	FailThreshold       int
	ProbeTimeout        time.Duration
	VerifyTimeout       time.Duration
	RetryDelay          time.Duration
	RollbackMaxAttempts int
	CommandTimeout      time.Duration
}

func DefaultConfig() Config {
	return Config{
		StateDir:            DefaultStateDir,
		AdminSocket:         DefaultAdminSocket,
		APISocket:           DefaultAPISocket,
		RuntimeDir:          DefaultRuntimeDir,
		Interface:           DefaultInterface,
		ManagementPorts:     []int{22, 80},
		ConfirmMinutes:      DefaultConfirmMinute,
		Probation:           DefaultProbation,
		ProbeInterval:       DefaultProbeInterval,
		FailThreshold:       DefaultFailThreshold,
		ProbeTimeout:        DefaultProbeTimeout,
		VerifyTimeout:       DefaultVerifyTimeout,
		RetryDelay:          DefaultRetryDelay,
		RollbackMaxAttempts: DefaultMaxRollbacks,
		CommandTimeout:      DefaultCommandTimeout,
	}
}

func ParsePortList(raw string) ([]int, error) {
	parts := strings.Split(raw, ",")
	seen := make(map[int]bool, len(parts))
	ports := make([]int, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("invalid management port %q", part)
		}
		if !seen[n] {
			seen[n] = true
			ports = append(ports, n)
		}
	}
	if len(ports) == 0 {
		return nil, errors.New("at least one management port is required")
	}
	return ports, nil
}

func ParseIPList(raw string) ([]string, error) {
	parts := strings.Split(raw, ",")
	seen := make(map[string]bool, len(parts))
	ips := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		ipText := part
		if strings.Contains(part, "/") {
			ip, _, err := net.ParseCIDR(part)
			if err != nil {
				return nil, fmt.Errorf("invalid management IP %q", part)
			}
			ipText = ip.String()
		} else {
			ip := net.ParseIP(part)
			if ip == nil {
				return nil, fmt.Errorf("invalid management IP %q", part)
			}
			ipText = ip.String()
		}
		if !seen[ipText] {
			seen[ipText] = true
			ips = append(ips, ipText)
		}
	}
	return ips, nil
}

func parseDurationValue(name, raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, fmt.Errorf("%s must not be empty", name)
	}
	if n, err := strconv.Atoi(raw); err == nil {
		return time.Duration(n) * time.Second, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid %s duration %q", name, raw)
	}
	return d, nil
}

// ApplyEnv overlays VANTAGE_GUARD_* variables. Empty variables are treated as
// unset so a systemd EnvironmentFile can leave defaults in place. Deployments
// must set the real management interface, IPs and listeners explicitly;
// DefaultInterface is only a development fallback.
func (c *Config) ApplyEnv(getenv func(string) string) error {
	if getenv == nil {
		return nil
	}
	value := func(name string) (string, bool) {
		raw := strings.TrimSpace(getenv(name))
		return raw, raw != ""
	}
	if v, ok := value("VANTAGE_GUARD_INTERFACE"); ok {
		c.Interface = v
	}
	if v, ok := value("VANTAGE_GUARD_MANAGEMENT_IPS"); ok {
		ips, err := ParseIPList(v)
		if err != nil {
			return err
		}
		c.ManagementIPs = ips
	}
	if v, ok := value("VANTAGE_GUARD_MANAGEMENT_PORTS"); ok {
		ports, err := ParsePortList(v)
		if err != nil {
			return err
		}
		c.ManagementPorts = ports
	}
	if v, ok := value("VANTAGE_GUARD_GATEWAY"); ok {
		if net.ParseIP(v) == nil {
			return fmt.Errorf("invalid VANTAGE_GUARD_GATEWAY %q", v)
		}
		c.Gateway = v
	}
	if v, ok := value("VANTAGE_GUARD_CONFIRM_MINUTES"); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid VANTAGE_GUARD_CONFIRM_MINUTES %q", v)
		}
		c.ConfirmMinutes = n
	}
	if v, ok := value("VANTAGE_GUARD_PROBATION"); ok {
		d, err := parseDurationValue("VANTAGE_GUARD_PROBATION", v)
		if err != nil {
			return err
		}
		c.Probation = d
	}
	if v, ok := value("VANTAGE_GUARD_PROBE_INTERVAL"); ok {
		d, err := parseDurationValue("VANTAGE_GUARD_PROBE_INTERVAL", v)
		if err != nil {
			return err
		}
		c.ProbeInterval = d
	}
	if v, ok := value("VANTAGE_GUARD_PROBE_TIMEOUT"); ok {
		d, err := parseDurationValue("VANTAGE_GUARD_PROBE_TIMEOUT", v)
		if err != nil {
			return err
		}
		c.ProbeTimeout = d
	}
	if v, ok := value("VANTAGE_GUARD_FAIL_THRESHOLD"); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid VANTAGE_GUARD_FAIL_THRESHOLD %q", v)
		}
		c.FailThreshold = n
	}
	return nil
}

func (c *Config) Validate() error {
	if c.StateDir == "" || c.AdminSocket == "" || c.APISocket == "" || c.RuntimeDir == "" {
		return errors.New("state directory, runtime directory and both socket paths are required")
	}
	absolute := func(path string) bool { return filepath.IsAbs(path) || strings.HasPrefix(path, "/") }
	if !absolute(c.StateDir) || !absolute(c.AdminSocket) || !absolute(c.APISocket) || !absolute(c.RuntimeDir) {
		return errors.New("state directory, runtime directory and socket paths must be absolute")
	}
	if filepath.Clean(c.AdminSocket) == filepath.Clean(c.APISocket) {
		return errors.New("admin and API sockets must be different files")
	}
	if !interfacePattern.MatchString(c.Interface) {
		return fmt.Errorf("invalid management interface name %q", c.Interface)
	}
	if len(c.ManagementPorts) == 0 {
		return errors.New("at least one management port is required")
	}
	seenPorts := map[int]bool{}
	for _, port := range c.ManagementPorts {
		if port < 1 || port > 65535 || seenPorts[port] {
			return fmt.Errorf("invalid or duplicate management port %d", port)
		}
		seenPorts[port] = true
	}
	for _, raw := range c.ManagementIPs {
		if net.ParseIP(raw) == nil {
			return fmt.Errorf("invalid management IP %q", raw)
		}
	}
	if c.Gateway != "" && net.ParseIP(c.Gateway) == nil {
		return fmt.Errorf("invalid management gateway %q", c.Gateway)
	}
	if c.ConfirmMinutes < 1 || c.ConfirmMinutes > 1440 {
		return errors.New("confirm minutes must be between 1 and 1440")
	}
	nativeWindow := time.Duration(c.ConfirmMinutes) * time.Minute
	if c.Probation <= 0 {
		return errors.New("probation window must be positive")
	}
	if nativeWindow-c.Probation < 10*time.Second {
		return fmt.Errorf("probation %s must end at least 10s before native commit-confirm (%s)", c.Probation, nativeWindow)
	}
	if c.Probation > 24*time.Hour {
		return errors.New("probation window is unreasonably long")
	}
	if c.ProbeInterval <= 0 {
		return errors.New("probe interval must be positive")
	}
	if c.ProbeTimeout <= 0 {
		return errors.New("probe timeout must be positive")
	}
	if c.FailThreshold < 1 || c.FailThreshold > 1000 {
		return errors.New("fail threshold must be between 1 and 1000")
	}
	if c.VerifyTimeout <= 0 {
		c.VerifyTimeout = DefaultVerifyTimeout
	}
	if c.RetryDelay < 0 {
		return errors.New("rollback retry delay must not be negative")
	}
	if c.RollbackMaxAttempts < 1 {
		c.RollbackMaxAttempts = DefaultMaxRollbacks
	}
	if c.CommandTimeout <= 0 {
		c.CommandTimeout = DefaultCommandTimeout
	}
	return nil
}
