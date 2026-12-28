package rescue

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"vantage/internal/vyos"
)

type DiagResult struct {
	OK    bool
	Lines []string
}

// NormalizeTarget accepts IP literals or conservative RFC-style hostnames. It
// never accepts whitespace, options, shell metacharacters or trailing dots.
func NormalizeTarget(raw string) (string, error) {
	value := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if value == "" || len(value) > 253 {
		return "", errors.New("target must be a hostname or IP address")
	}
	if net.ParseIP(value) != nil {
		return value, nil
	}
	labels := strings.Split(value, ".")
	for _, label := range labels {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("hostname contains an invalid label")
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
				return "", errors.New("hostname may contain only ASCII letters, digits, hyphen and dot")
			}
		}
	}
	return value, nil
}

func NormalizePort(raw string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 1 || n > 65535 {
		return 0, errors.New("port must be an integer from 1 to 65535")
	}
	return n, nil
}

func formatDurationMS(d time.Duration) string {
	return fmt.Sprintf("%.2f ms", float64(d.Microseconds())/1000.0)
}

func Ping(ctx context.Context, rawHost string, count int, timeout time.Duration) DiagResult {
	host, err := NormalizeTarget(rawHost)
	if err != nil {
		return DiagResult{Lines: []string{"ERROR: " + err.Error()}}
	}
	if count < 1 || count > 4 {
		count = 4
	}
	if timeout <= 0 {
		timeout = time.Second
	}
	result, err := vyos.PingHost(ctx, host, count, timeout)
	if err != nil {
		return pingFallback(ctx, host, count, timeout, err)
	}
	lines := []string{fmt.Sprintf("PING %s (%s): %d probe(s), timeout %s", host, result.Address, count, timeout)}
	for i, rtt := range result.RTTs {
		lines = append(lines, fmt.Sprintf("reply seq=%d bytes=18 time=%s", i+1, formatDurationMS(rtt)))
	}
	loss := 100.0
	if result.Sent > 0 {
		loss = float64(result.Sent-result.Received) * 100 / float64(result.Sent)
	}
	lines = append(lines, fmt.Sprintf("%d sent, %d received, %.1f%% loss", result.Sent, result.Received, loss))
	if result.Received > 0 {
		lines = append(lines, fmt.Sprintf("rtt min/avg/max = %s / %s / %s", formatDurationMS(result.Min), formatDurationMS(result.Avg), formatDurationMS(result.Max)))
	}
	return DiagResult{OK: result.Received > 0, Lines: lines}
}

func TCPProbe(ctx context.Context, rawHost, rawPort string, timeout time.Duration) DiagResult {
	host, err := NormalizeTarget(rawHost)
	if err != nil {
		return DiagResult{Lines: []string{"ERROR: " + err.Error()}}
	}
	port, err := NormalizePort(rawPort)
	if err != nil {
		return DiagResult{Lines: []string{"ERROR: " + err.Error()}}
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	address := net.JoinHostPort(host, strconv.Itoa(port))
	started := time.Now()
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	elapsed := time.Since(started)
	if err != nil {
		return DiagResult{Lines: []string{fmt.Sprintf("TCP %s: FAILED (%s) after %s", address, err.Error(), formatDurationMS(elapsed))}}
	}
	remote := conn.RemoteAddr().String()
	_ = conn.Close()
	return DiagResult{OK: true, Lines: []string{fmt.Sprintf("TCP %s: connected to %s in %s", address, remote, formatDurationMS(elapsed))}}
}

func DNSLookup(ctx context.Context, rawHost string, timeout time.Duration) DiagResult {
	host, err := NormalizeTarget(rawHost)
	if err != nil {
		return DiagResult{Lines: []string{"ERROR: " + err.Error()}}
	}
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	resolveCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(resolveCtx, host)
	if err != nil {
		return DiagResult{Lines: []string{fmt.Sprintf("DNS %s: FAILED (%s)", host, err.Error())}}
	}
	v4 := []string{}
	v6 := []string{}
	seen := map[string]bool{}
	for _, addr := range addrs {
		text := addr.IP.String()
		if seen[text] {
			continue
		}
		seen[text] = true
		if addr.IP.To4() != nil {
			v4 = append(v4, text)
		} else {
			v6 = append(v6, text)
		}
	}
	sort.Strings(v4)
	sort.Strings(v6)
	lines := []string{fmt.Sprintf("DNS %s: %d unique address(es)", host, len(v4)+len(v6))}
	for _, item := range v4 {
		lines = append(lines, "A    "+item)
	}
	for _, item := range v6 {
		lines = append(lines, "AAAA "+item)
	}
	return DiagResult{OK: len(v4)+len(v6) > 0, Lines: lines}
}
