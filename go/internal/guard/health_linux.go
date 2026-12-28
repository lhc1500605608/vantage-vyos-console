//go:build linux

package guard

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"vantage/internal/vyos"
)

type SystemProbe struct {
	SysClassNet string
	ProcNet     string
	Ping        func(context.Context, string, int, time.Duration) (vyos.PingResult, error)
}

func NewSystemProbe() *SystemProbe {
	return &SystemProbe{SysClassNet: "/sys/class/net", ProcNet: "/proc/net", Ping: vyos.PingHost}
}

func InterfaceIPs(interfaceName string) ([]string, error) {
	iface, err := net.InterfaceByName(interfaceName)
	if err != nil {
		return nil, err
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	set := map[string]bool{}
	out := []string{}
	for _, addr := range addrs {
		var ip net.IP
		switch value := addr.(type) {
		case *net.IPNet:
			ip = value.IP
		case *net.IPAddr:
			ip = value.IP
		}
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
			continue
		}
		text := ip.String()
		if !set[text] {
			set[text] = true
			out = append(out, text)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (p *SystemProbe) linkUp(interfaceName string) bool {
	base := filepath.Join(p.SysClassNet, interfaceName)
	stateRaw, err := os.ReadFile(filepath.Join(base, "operstate"))
	if err != nil {
		return false
	}
	state := strings.TrimSpace(string(stateRaw))
	if state != "up" && state != "unknown" {
		return false
	}
	if carrierRaw, err := os.ReadFile(filepath.Join(base, "carrier")); err == nil {
		return strings.TrimSpace(string(carrierRaw)) == "1"
	}
	return state == "up"
}

func (p *SystemProbe) listeners() ([]Listener, bool) {
	all := []Listener{}
	okAny := false
	for _, name := range []string{"tcp", "tcp6"} {
		f, err := os.Open(filepath.Join(p.ProcNet, name))
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			continue
		}
		listeners, parseErr := ParseProcNetListeners(f)
		_ = f.Close()
		if parseErr == nil {
			okAny = true
			all = append(all, listeners...)
		}
	}
	return all, okAny
}

func containsIP(actual []string, wanted string) bool {
	wantIP := net.ParseIP(wanted)
	if wantIP == nil {
		return false
	}
	for _, value := range actual {
		if got := net.ParseIP(value); got != nil && got.Equal(wantIP) {
			return true
		}
	}
	return false
}

func (p *SystemProbe) pingGateway(ctx context.Context, cfg Config) bool {
	if p.Ping == nil || cfg.Gateway == "" {
		return false
	}
	timeout := cfg.ProbeTimeout
	if timeout <= 0 {
		timeout = DefaultProbeTimeout
	}
	result, err := p.Ping(ctx, cfg.Gateway, 1, timeout)
	return err == nil && result.Received > 0
}

func (p *SystemProbe) Capture(ctx context.Context, cfg Config) (ProbeBaseline, error) {
	baseline := ProbeBaseline{
		Interface:  cfg.Interface,
		Ports:      append([]int(nil), cfg.ManagementPorts...),
		Gateway:    cfg.Gateway,
		CapturedAt: time.Now().UTC(),
	}
	baseline.LinkUp = p.linkUp(cfg.Interface)
	actualIPs, err := InterfaceIPs(cfg.Interface)
	if err != nil {
		actualIPs = nil
	}
	required := append([]string(nil), cfg.ManagementIPs...)
	if len(required) == 0 {
		required = actualIPs
	}
	baseline.RequiredIPs = required
	baseline.AddressesOK = len(required) > 0
	for _, ip := range required {
		if !containsIP(actualIPs, ip) {
			baseline.AddressesOK = false
		}
	}
	listeners, ok := p.listeners()
	if ok {
		baseline.PortsOK, _ = PortsListening(listeners, cfg.ManagementPorts)
	} else {
		baseline.PortsOK = false
	}
	if cfg.Gateway != "" {
		if ctx.Err() != nil {
			return ProbeBaseline{}, ctx.Err()
		}
		baseline.GatewayReachable = p.pingGateway(ctx, cfg)
		baseline.GatewayCheck = baseline.GatewayReachable
	}
	baseline.Healthy = baseline.LinkUp && baseline.AddressesOK && baseline.PortsOK
	return baseline, nil
}

func (p *SystemProbe) Check(ctx context.Context, baseline ProbeBaseline, cfg Config) ProbeResult {
	now := time.Now().UTC()
	if !baseline.Healthy {
		return ProbeResult{Healthy: true, Skipped: true, Detail: "pre-apply baseline was unhealthy; health enforcement disabled", CheckedAt: now}
	}
	result := ProbeResult{CheckedAt: now}
	result.LinkUp = p.linkUp(cfg.Interface)
	if !result.LinkUp {
		result.Detail = fmt.Sprintf("management interface %s link is down", cfg.Interface)
		return result
	}
	actualIPs, err := InterfaceIPs(cfg.Interface)
	if err != nil {
		result.Detail = fmt.Sprintf("management interface %s is unavailable", cfg.Interface)
		return result
	}
	result.AddressesOK = len(baseline.RequiredIPs) > 0
	for _, ip := range baseline.RequiredIPs {
		if !containsIP(actualIPs, ip) {
			result.AddressesOK = false
			if result.Detail == "" {
				result.Detail = "management IP missing: " + ip
			}
		}
	}
	if !result.AddressesOK {
		if result.Detail == "" {
			result.Detail = "management interface has no configured IP"
		}
		return result
	}
	listeners, ok := p.listeners()
	if !ok {
		result.Detail = "cannot read local listening sockets"
		return result
	}
	missing := []int{}
	result.PortsOK, missing = PortsListening(listeners, baseline.Ports)
	if !result.PortsOK {
		parts := make([]string, len(missing))
		for i, port := range missing {
			parts[i] = fmt.Sprintf("%d", port)
		}
		result.Detail = "management listener missing on port(s): " + strings.Join(parts, ",")
		return result
	}
	if baseline.GatewayCheck {
		if ctx.Err() != nil {
			result.Detail = "probe cancelled"
			return result
		}
		result.GatewayOK = p.pingGateway(ctx, cfg)
		if !result.GatewayOK {
			result.Detail = "management gateway is unreachable"
			return result
		}
	} else {
		result.GatewayOK = true
	}
	result.Healthy = true
	return result
}
