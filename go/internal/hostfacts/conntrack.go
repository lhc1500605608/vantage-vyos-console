package hostfacts

import (
	"bytes"
	"context"
	"sort"
	"strconv"
	"strings"
)

const (
	conntrackProcPath  = "proc/net/nf_conntrack"
	conntrackCountPath = "proc/sys/net/netfilter/nf_conntrack_count"
	conntrackMaxPath   = "proc/sys/net/netfilter/nf_conntrack_max"
)

// Conntrack reads active Linux netfilter conntrack sessions from
// /proc/net/nf_conntrack (with fallback to `conntrack -L -o extended`) along
// with the kernel count and max sysctls. Sessions are sorted by total bytes
// descending and capped at MaxConntrackEntries.
func (c *Collector) Conntrack(ctx context.Context) ConntrackFacts {
	facts := ConntrackFacts{Items: []ConntrackEntry{}}
	if v, ok := c.readInt64Sysctl(conntrackCountPath); ok {
		facts.Count = &v
	}
	if v, ok := c.readInt64Sysctl(conntrackMaxPath); ok {
		facts.Max = &v
	}

	if data, truncated, err := readFileLimited(c.fsys, conntrackProcPath, MaxConntrackBytes); err == nil {
		facts.Available = true
		facts.Source = "procfs"
		if truncated {
			facts.Truncated = true
		}
		items, parseTruncated := parseConntrackText(data, truncated)
		facts.Items = items
		if parseTruncated {
			facts.Truncated = true
		}
		return facts
	} else {
		facts.Errors = appendError(facts.Errors, "/"+conntrackProcPath+": "+fsErrorText(err))
	}

	// Fallback to the `conntrack` CLI when /proc/net/nf_conntrack is absent or
	// disabled (some kernels disable NF_CONNTRACK_PROCFS).
	if len(c.conntrackPaths) > 0 {
		out, err := c.runFixed(ctx, "conntrack", c.conntrackPaths, []string{"-L", "-o", "extended"})
		if fail := commandFailure("conntrack", out, err); fail == "" {
			facts.Available = true
			facts.Source = "conntrack"
			facts.Errors = nil
			items, parseTruncated := parseConntrackText([]byte(out.Stdout), false)
			facts.Items = items
			if parseTruncated {
				facts.Truncated = true
			}
			return facts
		} else {
			facts.Errors = appendError(facts.Errors, fail)
		}
	}

	// Even when the full table is inaccessible (e.g. unprivileged user),
	// keep Count/Max populated when sysctls succeeded.
	return facts
}

func (c *Collector) readInt64Sysctl(relPath string) (int64, bool) {
	data, _, err := readFileLimited(c.fsys, relPath, 64)
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

func parseConntrackText(data []byte, fileTruncated bool) ([]ConntrackEntry, bool) {
	if fileTruncated && len(data) > 0 && data[len(data)-1] != '\n' {
		if cut := bytes.LastIndexByte(data, '\n'); cut >= 0 {
			data = data[:cut]
		}
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	entries := make([]ConntrackEntry, 0, min(len(lines), MaxConntrackEntries))
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if entry, ok := parseConntrackLine(line); ok {
			entries = append(entries, entry)
		}
	}
	sort.SliceStable(entries, func(i, j int) bool {
		ti := entries[i].BytesOrig + entries[i].BytesReply
		tj := entries[j].BytesOrig + entries[j].BytesReply
		if ti != tj {
			return ti > tj
		}
		pi := entries[i].PacketsOrig + entries[i].PacketsReply
		pj := entries[j].PacketsOrig + entries[j].PacketsReply
		if pi != pj {
			return pi > pj
		}
		if entries[i].SrcIP != entries[j].SrcIP {
			return entries[i].SrcIP < entries[j].SrcIP
		}
		return entries[i].DstIP < entries[j].DstIP
	})
	truncated := false
	if len(entries) > MaxConntrackEntries {
		entries = entries[:MaxConntrackEntries]
		truncated = true
	}
	return entries, truncated
}

// parseConntrackLine parses one line from /proc/net/nf_conntrack or
// `conntrack -L -o extended`. Example:
// ipv4     2 tcp      6 431999 ESTABLISHED src=10.0.0.5 dst=1.1.1.1 sport=51234 dport=443 packets=12 bytes=1840 src=1.1.1.1 dst=203.0.113.2 sport=443 dport=51234 packets=14 bytes=8920 [ASSURED] mark=0 use=2
func parseConntrackLine(line string) (ConntrackEntry, bool) {
	fields := strings.Fields(line)
	if len(fields) < 6 {
		return ConntrackEntry{}, false
	}
	entry := ConntrackEntry{}
	idx := 0
	if fields[0] == "ipv4" || fields[0] == "ipv6" {
		entry.Family = fields[0]
		idx = 2 // skip L3 proto number
	}
	if idx >= len(fields) {
		return ConntrackEntry{}, false
	}
	entry.Protocol = strings.ToLower(fields[idx])
	idx++
	// Skip L4 proto number if numeric
	if idx < len(fields) && isAllDigits(fields[idx]) {
		idx++
	}
	// TTL seconds
	if idx < len(fields) && isAllDigits(fields[idx]) {
		if ttl, err := strconv.Atoi(fields[idx]); err == nil && ttl >= 0 {
			entry.TTLSeconds = ttl
		}
		idx++
	}
	// Optional TCP/SCTP state token (uppercase word without '=' or '[')
	if idx < len(fields) && !strings.Contains(fields[idx], "=") && !strings.HasPrefix(fields[idx], "[") {
		entry.State = strings.ToUpper(fields[idx])
		idx++
	}

	origSrcSeen := false
	origPacketsSeen := false
	origBytesSeen := false
	for ; idx < len(fields); idx++ {
		tok := fields[idx]
		if tok == "[ASSURED]" {
			entry.Assured = true
			continue
		}
		k, v, hasEq := strings.Cut(tok, "=")
		if !hasEq {
			continue
		}
		switch k {
		case "src":
			ip, fam, ok := canonicalIP(v)
			if !ok {
				continue
			}
			if !origSrcSeen {
				entry.SrcIP = ip
				if entry.Family == "" {
					entry.Family = fam
				}
				origSrcSeen = true
			} else if entry.ReplySrcIP == "" {
				entry.ReplySrcIP = ip
			}
		case "dst":
			ip, fam, ok := canonicalIP(v)
			if !ok {
				continue
			}
			if entry.DstIP == "" {
				entry.DstIP = ip
				if entry.Family == "" {
					entry.Family = fam
				}
			} else if entry.ReplyDstIP == "" {
				entry.ReplyDstIP = ip
			}
		case "sport":
			if entry.SrcPort == 0 {
				if p, err := strconv.Atoi(v); err == nil && p > 0 && p <= 65535 {
					entry.SrcPort = p
				}
			}
		case "dport":
			if entry.DstPort == 0 {
				if p, err := strconv.Atoi(v); err == nil && p > 0 && p <= 65535 {
					entry.DstPort = p
				}
			}
		case "packets":
			if n, err := strconv.ParseUint(v, 10, 64); err == nil {
				if !origPacketsSeen {
					entry.PacketsOrig = n
					origPacketsSeen = true
				} else {
					entry.PacketsReply = n
				}
			}
		case "bytes":
			if n, err := strconv.ParseUint(v, 10, 64); err == nil {
				if !origBytesSeen {
					entry.BytesOrig = n
					origBytesSeen = true
				} else {
					entry.BytesReply = n
				}
			}
		}
	}
	if entry.SrcIP == "" || entry.DstIP == "" {
		return ConntrackEntry{}, false
	}
	if entry.Family == "" {
		entry.Family = "ipv4"
	}
	if entry.State == "" && entry.Assured {
		entry.State = "ASSURED"
	}
	return entry, true
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
