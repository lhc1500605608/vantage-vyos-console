//go:build !linux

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

func RestartServiceNow(context.Context, string) (string, error) {
	return "", errRescueUnsupported
}

func ScheduleRestart(string, time.Duration) error { return errRescueUnsupported }
