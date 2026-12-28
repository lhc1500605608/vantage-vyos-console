//go:build !linux

package rescue

import (
	"runtime"
	"time"

	"vantage/internal/guard"
)

type HostInfo struct {
	Hostname       string
	Platform       string
	Uptime         time.Duration
	MemTotalKB     int64
	MemAvailableKB int64
	MemUsedKB      int64
}

func IsRoot() bool { return false }

func ReadHostInfo() HostInfo {
	return HostInfo{Platform: runtime.GOOS + "/" + runtime.GOARCH}
}

type ManagementInfo struct {
	InterfaceName  string
	OperState      string
	Carrier        string
	Addresses      []string
	DefaultGateway string
	Listeners      []guard.ListenerSummary
	MissingPorts   []int
	Healthy        bool
}

func ManagementOverviewFor(cfg guard.Config) ManagementInfo {
	return ManagementInfo{InterfaceName: cfg.Interface, OperState: "unknown", Carrier: "unknown"}
}

func ManagementOverview(cfg guard.Config) ManagementInfo { return ManagementOverviewFor(cfg) }
