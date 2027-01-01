//go:build linux

package rescue

import (
	"context"
	"fmt"
	"strings"
	"time"
)

var allowedServiceUnits = map[string]string{
	"vantage-guardd": "vantage-guardd.service",
	"vantage-api":    "vantage-api.service",
	"vantage-podman": "vantage-podman.service",
	"vyos-http-api":  "vyos-http-api.service",
}

func ServiceUnit(name string) (string, error) {
	clean := strings.TrimSuffix(strings.TrimSpace(strings.ToLower(name)), ".service")
	if unit, ok := allowedServiceUnits[clean]; ok {
		return unit, nil
	}
	return "", fmt.Errorf("service %q is not in the rescue restart allowlist", name)
}

func RestartServiceNow(ctx context.Context, name string) (string, error) {
	unit, err := ServiceUnit(name)
	if err != nil {
		return "", err
	}
	output, err := runFixed(ctx, 20*time.Second, "systemctl", "restart", unit)
	clean := strings.Join(strings.Fields(output), " ")
	if len(clean) > 240 {
		clean = clean[:240]
	}
	if err != nil {
		if clean != "" {
			return unit, fmt.Errorf("systemctl restart %s failed: %v (%s)", unit, err, clean)
		}
		return unit, fmt.Errorf("systemctl restart %s failed: %w", unit, err)
	}
	return unit, nil
}

// ScheduleRestart is used by guardd when asked to restart its own unit: the
// response is flushed before systemd stops the current process.
func ScheduleRestart(name string, delay time.Duration) error {
	unit, err := ServiceUnit(name)
	if err != nil {
		return err
	}
	go func() {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		<-timer.C
		_, _ = runFixed(context.Background(), 30*time.Second, "systemctl", "restart", unit)
	}()
	return nil
}
