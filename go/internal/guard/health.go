package guard

import (
	"bufio"
	"context"
	"encoding/hex"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

type ProbeBaseline struct {
	Interface        string    `json:"interface"`
	RequiredIPs      []string  `json:"requiredIps"`
	Ports            []int     `json:"ports"`
	Healthy          bool      `json:"healthy"`
	LinkUp           bool      `json:"linkUp"`
	AddressesOK      bool      `json:"addressesOk"`
	PortsOK          bool      `json:"portsOk"`
	Gateway          string    `json:"gateway,omitempty"`
	GatewayCheck     bool      `json:"gatewayCheck"`
	GatewayReachable bool      `json:"gatewayReachable"`
	CapturedAt       time.Time `json:"capturedAt"`
}

type ProbeResult struct {
	Healthy     bool      `json:"healthy"`
	Skipped     bool      `json:"skipped,omitempty"`
	LinkUp      bool      `json:"linkUp"`
	AddressesOK bool      `json:"addressesOk"`
	PortsOK     bool      `json:"portsOk"`
	GatewayOK   bool      `json:"gatewayOk"`
	Detail      string    `json:"detail,omitempty"`
	CheckedAt   time.Time `json:"checkedAt"`
}

// HealthProbe is injectable so the state machine can be tested without Linux
// sockets, sysfs or root privileges.
type HealthProbe interface {
	Capture(ctx context.Context, cfg Config) (ProbeBaseline, error)
	Check(ctx context.Context, baseline ProbeBaseline, cfg Config) ProbeResult
}

type Listener struct {
	Address  string
	Port     int
	Loopback bool
}

// ParseProcNetListeners parses /proc/net/tcp or /proc/net/tcp6. It is exported
// for the offline rescue view and pure-logic tests.
func ParseProcNetListeners(r io.Reader) ([]Listener, error) {
	result := []Listener{}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	first := true
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if first {
			first = false
			continue
		}
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[3] != "0A" {
			continue
		}
		colon := strings.LastIndexByte(fields[1], ':')
		if colon < 1 {
			continue
		}
		addrHex := fields[1][:colon]
		port64, err := strconv.ParseUint(fields[1][colon+1:], 16, 16)
		if err != nil {
			continue
		}
		raw, err := hex.DecodeString(addrHex)
		if err != nil || (len(raw) != 4 && len(raw) != 16) {
			continue
		}
		for i := 0; i < len(raw); i += 4 {
			raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
		}
		ip := net.IP(raw)
		result = append(result, Listener{Address: ip.String(), Port: int(port64), Loopback: ip.IsLoopback()})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

func PortsListening(listeners []Listener, ports []int) (bool, []int) {
	missing := []int{}
	for _, port := range ports {
		found := false
		for _, listener := range listeners {
			if listener.Port == port && !listener.Loopback {
				found = true
				break
			}
		}
		if !found {
			missing = append(missing, port)
		}
	}
	return len(missing) == 0, missing
}

type ListenerSummary struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
}

func SummarizeListeners(listeners []Listener, ports []int) []ListenerSummary {
	wanted := map[int]bool{}
	for _, p := range ports {
		wanted[p] = true
	}
	out := []ListenerSummary{}
	seen := map[string]bool{}
	for _, l := range listeners {
		if len(wanted) > 0 && !wanted[l.Port] {
			continue
		}
		key := net.JoinHostPort(l.Address, strconv.Itoa(l.Port))
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, ListenerSummary{Address: l.Address, Port: l.Port})
	}
	return out
}
