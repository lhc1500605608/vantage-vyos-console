//go:build linux

package rescue

import (
	"bufio"
	"os"
	"runtime"
	"strconv"
	"strings"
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

func IsRoot() bool { return os.Geteuid() == 0 }

func ReadHostInfo() HostInfo {
	hostname, _ := os.Hostname()
	info := HostInfo{Hostname: hostname, Platform: "linux/amd64"}
	if raw, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) > 0 {
			if seconds, err := strconv.ParseFloat(fields[0], 64); err == nil {
				info.Uptime = time.Duration(seconds * float64(time.Second))
			}
		}
	}
	file, err := os.Open("/proc/meminfo")
	if err == nil {
		defer file.Close()
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) < 2 {
				continue
			}
			value, err := strconv.ParseInt(fields[1], 10, 64)
			if err != nil {
				continue
			}
			switch fields[0] {
			case "MemTotal:":
				info.MemTotalKB = value
			case "MemAvailable:":
				info.MemAvailableKB = value
			}
		}
	}
	if info.MemUsedKB == 0 && info.MemTotalKB >= info.MemAvailableKB {
		info.MemUsedKB = info.MemTotalKB - info.MemAvailableKB
	}
	info.Platform = runtime.GOOS + "/" + runtime.GOARCH
	return info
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

func readTrim(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(raw))
}

func ManagementOverviewFor(cfg guard.Config) ManagementInfo {
	overview := ManagementInfo{
		InterfaceName: cfg.Interface,
		OperState:     readTrim("/sys/class/net/" + cfg.Interface + "/operstate"),
		Carrier:       readTrim("/sys/class/net/" + cfg.Interface + "/carrier"),
	}
	if addrs, err := guard.InterfaceIPs(cfg.Interface); err == nil {
		overview.Addresses = addrs
	}
	if raw, err := os.ReadFile("/proc/net/route"); err == nil {
		for i, line := range strings.Split(string(raw), "\n") {
			if i == 0 {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 3 || fields[1] != "00000000" {
				continue
			}
			if gw, ok := decodeLittleEndianIPv4(fields[2]); ok && gw != "0.0.0.0" {
				overview.DefaultGateway = gw
				break
			}
		}
	}
	listeners := []guard.Listener{}
	for _, name := range []string{"tcp", "tcp6"} {
		f, err := os.Open("/proc/net/" + name)
		if err != nil {
			continue
		}
		parsed, err := guard.ParseProcNetListeners(f)
		_ = f.Close()
		if err == nil {
			listeners = append(listeners, parsed...)
		}
	}
	if overview.DefaultGateway == "" {
		overview.DefaultGateway = cfg.Gateway
	}
	overview.Listeners = guard.SummarizeListeners(listeners, cfg.ManagementPorts)
	_, missing := guard.PortsListening(listeners, cfg.ManagementPorts)
	overview.MissingPorts = missing
	overview.Healthy = (overview.OperState == "up" || overview.OperState == "unknown") && overview.Carrier == "1" && len(overview.Addresses) > 0 && len(missing) == 0
	return overview
}

func ManagementOverview(cfg guard.Config) ManagementInfo { return ManagementOverviewFor(cfg) }
