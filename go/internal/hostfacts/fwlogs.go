package hostfacts

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"strconv"
	"strings"
)

var journalctlFirewallArgs = []string{"-k", "-n", "400", "--no-pager", "--output=short-unix"}

// FirewallLogs reads recent kernel firewall log messages via `journalctl -k`
// and parses standard VyOS nftables / iptables netfilter log lines containing
// SRC=... DST=... into structured FirewallLogEntry items (newest first).
func (c *Collector) FirewallLogs(ctx context.Context) FirewallLogFacts {
	facts := FirewallLogFacts{Items: []FirewallLogEntry{}}
	out, err := c.runFixed(ctx, "journalctl", c.journalctlPaths, journalctlFirewallArgs)
	if fail := commandFailure("journalctl", out, err); fail != "" {
		facts.Errors = appendError(facts.Errors, fail)
		return facts
	}
	facts.Available = true
	facts.Source = "journalctl"
	items := parseFirewallLogOutput([]byte(out.Stdout))
	if len(items) > MaxFirewallLogEntries {
		items = items[:MaxFirewallLogEntries]
		facts.Truncated = true
	}
	facts.Items = items
	return facts
}

func parseFirewallLogOutput(raw []byte) []FirewallLogEntry {
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	parsed := make([]FirewallLogEntry, 0, 64)
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || !strings.Contains(line, "SRC=") || !strings.Contains(line, "DST=") {
			continue
		}
		if entry, ok := parseFirewallLogLine(line); ok {
			parsed = append(parsed, entry)
		}
	}
	// Reverse to newest-first order.
	for i, j := 0, len(parsed)-1; i < j; i, j = i+1, j-1 {
		parsed[i], parsed[j] = parsed[j], parsed[i]
	}
	return parsed
}

// parseFirewallLogLine parses a `journalctl -k --output=short-unix` line such as:
// 1767181234.123456 vyos kernel: [ipv4-INP-filter-20-D]IN=eth0 OUT= MAC=... SRC=198.51.100.23 DST=10.233.0.190 LEN=60 ... PROTO=TCP SPT=51422 DPT=22 ...
// or [WAN_IN-default-D] IN=eth0 OUT=eth1 SRC=... DST=... PROTO=UDP SPT=5353 DPT=5353
func parseFirewallLogLine(line string) (FirewallLogEntry, bool) {
	// Parse leading unix timestamp from short-unix format.
	var tsMs int64
	body := line
	if sp := strings.IndexByte(line, ' '); sp > 0 {
		if sec, err := strconv.ParseFloat(line[:sp], 64); err == nil && sec > 1_000_000_000 && !math.IsNaN(sec) && !math.IsInf(sec, 0) {
			tsMs = int64(math.Round(sec * 1000))
			body = strings.TrimSpace(line[sp+1:])
		}
	}
	if idx := strings.Index(body, "kernel:"); idx >= 0 {
		body = strings.TrimSpace(body[idx+len("kernel:"):])
	}

	prefix := ""
	if strings.HasPrefix(body, "[") {
		if end := strings.IndexByte(body, ']'); end > 1 && end < 96 {
			prefix = strings.TrimSpace(body[1:end])
			body = strings.TrimSpace(body[end+1:])
		}
	}
	// Handle optional kernel uptime bracket `[12345.678901]` before the VyOS prefix.
	if prefix != "" && isKernelUptimeBracket(prefix) && strings.HasPrefix(body, "[") {
		if end := strings.IndexByte(body, ']'); end > 1 && end < 96 {
			prefix = strings.TrimSpace(body[1:end])
			body = strings.TrimSpace(body[end+1:])
		}
	}

	entry := FirewallLogEntry{
		Timestamp: tsMs,
		Prefix:    sanitizeLine(prefix, 64),
		Action:    "drop",
	}
	parseVyosLogPrefix(prefix, &entry)

	for _, tok := range strings.Fields(body) {
		k, v, ok := strings.Cut(tok, "=")
		if !ok {
			continue
		}
		switch k {
		case "IN":
			entry.InIface = sanitizeLine(v, 32)
		case "OUT":
			entry.OutIface = sanitizeLine(v, 32)
		case "SRC":
			if ip, _, valid := canonicalIP(v); valid {
				entry.SrcIP = ip
			}
		case "DST":
			if ip, _, valid := canonicalIP(v); valid {
				entry.DstIP = ip
			}
		case "PROTO":
			entry.Protocol = strings.ToUpper(sanitizeLine(v, 16))
		case "SPT":
			if p, err := strconv.Atoi(v); err == nil && p > 0 && p <= 65535 {
				entry.SrcPort = p
			}
		case "DPT":
			if p, err := strconv.Atoi(v); err == nil && p > 0 && p <= 65535 {
				entry.DstPort = p
			}
		}
	}
	if entry.SrcIP == "" || entry.DstIP == "" {
		return FirewallLogEntry{}, false
	}
	if entry.Protocol == "" {
		entry.Protocol = "IP"
	}
	entry.RawSummary = fmt.Sprintf("%s %s -> %s", entry.Protocol, formatHostPort(entry.SrcIP, entry.SrcPort), formatHostPort(entry.DstIP, entry.DstPort))
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d|%s|%s|%s|%s|%d|%d", entry.Timestamp, entry.Prefix, entry.SrcIP, entry.DstIP, entry.Protocol, entry.SrcPort, entry.DstPort)))
	entry.ID = "fwlog-" + hex.EncodeToString(sum[:8])
	return entry, true
}

func isKernelUptimeBracket(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && r != '.' && r != ' ' {
			return false
		}
	}
	return true
}

// parseVyosLogPrefix interprets VyOS firewall log prefixes:
// - VyOS 1.4/1.5 nftables: ipv4-INP-filter-20-D, ipv4-FWD-filter-default-D, ipv6-INP-filter-10-R
// - Legacy iptables: WAN_IN-10-D, WAN_LOCAL-default-D, VP_BLOCK-100-D
func parseVyosLogPrefix(prefix string, entry *FirewallLogEntry) {
	if prefix == "" {
		return
	}
	parts := strings.Split(prefix, "-")
	if len(parts) >= 2 {
		last := strings.ToUpper(parts[len(parts)-1])
		switch last {
		case "D", "DROP":
			entry.Action = "drop"
			parts = parts[:len(parts)-1]
		case "R", "REJECT":
			entry.Action = "reject"
			parts = parts[:len(parts)-1]
		case "A", "ACCEPT":
			entry.Action = "accept"
			parts = parts[:len(parts)-1]
		}
	}
	if len(parts) >= 2 {
		last := parts[len(parts)-1]
		if isAllDigits(last) || strings.EqualFold(last, "default") {
			entry.Rule = last
			entry.Chain = strings.Join(parts[:len(parts)-1], "-")
			return
		}
	}
	entry.Chain = strings.Join(parts, "-")
}

func formatHostPort(ip string, port int) string {
	if port <= 0 {
		return ip
	}
	if strings.Contains(ip, ":") {
		return fmt.Sprintf("[%s]:%d", ip, port)
	}
	return fmt.Sprintf("%s:%d", ip, port)
}
