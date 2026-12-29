package hostfacts

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// neighborArgs is the fixed argv for the ARP/NDP cache.
var neighborArgs = []string{"-j", "neigh", "show"}

type rawNeighbor struct {
	Dst         string          `json:"dst"`
	Dev         string          `json:"dev"`
	Lladdr      string          `json:"lladdr"`
	State       json.RawMessage `json:"state"`
	Router      bool            `json:"router"`
	Proxy       bool            `json:"proxy"`
	ExternLearn bool            `json:"extern_learn"`
}

// Neighbors collects ARP/NDP entries for endpoint discovery. It prefers
// `ip -j neigh show` (IPv4 and IPv6 with NUD state) and falls back to
// /proc/net/arp (IPv4 only, COMPLETE/INCOMPLETE) when iproute2 is unavailable.
func (c *Collector) Neighbors(ctx context.Context) NeighborFacts {
	facts := NeighborFacts{Items: []Neighbor{}}
	ipProblem := ""
	outcome, err := c.runFixed(ctx, "ip neigh", c.ipPaths, neighborArgs)
	switch {
	case commandFailure("ip neigh", outcome, err) != "":
		ipProblem = commandFailure("ip neigh", outcome, err)
	case len(outcome.Stdout) > MaxCommandOutputBytes:
		ipProblem = fmt.Sprintf("ip neigh: output exceeded %d bytes", MaxCommandOutputBytes)
	default:
		items, perr := parseNeighborsJSON([]byte(outcome.Stdout))
		if perr == nil {
			facts.Available = true
			facts.Source = "ip"
			finalizeNeighbors(&facts, items)
			return facts
		}
		ipProblem = "ip neigh: " + sanitizeLine(perr.Error(), 160)
	}

	data, fileTruncated, rerr := readFileLimited(c.fsys, "proc/net/arp", MaxProcFileBytes)
	if rerr != nil {
		facts.Errors = appendError(facts.Errors, ipProblem)
		facts.Errors = appendError(facts.Errors, "proc/net/arp: "+fsErrorText(rerr))
		return facts
	}
	if ipProblem != "" {
		facts.Errors = appendError(facts.Errors, ipProblem)
	}
	facts.Available = true
	facts.Source = "proc"
	if fileTruncated {
		facts.Truncated = true
	}
	finalizeNeighbors(&facts, parseProcNetARP(data))
	return facts
}

func parseNeighborsJSON(data []byte) ([]Neighbor, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty output")
	}
	var raw []rawNeighbor
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return nil, fmt.Errorf("invalid JSON: %v", err)
	}
	items := make([]Neighbor, 0, len(raw))
	for _, entry := range raw {
		ip, family, ok := canonicalIP(entry.Dst)
		if !ok {
			continue
		}
		tokens := parseNeighborStates(entry.State)
		state, states := classifyNeighborState(tokens)
		neighbor := Neighbor{
			IP:     ip,
			Family: family,
			Dev:    strings.TrimSpace(entry.Dev),
			State:  state,
			States: states,
			Router: entry.Router,
			Proxy:  entry.Proxy,
			Source: "ip",
		}
		// Depending on the iproute2 version the router/proxy flags appear
		// either as separate JSON booleans or as extra state tokens.
		for _, token := range states {
			switch token {
			case "ROUTER":
				neighbor.Router = true
			case "PROXY":
				neighbor.Proxy = true
			}
		}
		if mac, ok := normalizeMAC(entry.Lladdr); ok {
			neighbor.MAC = mac
		}
		items = append(items, neighbor)
	}
	return items, nil
}

// parseNeighborStates accepts the array form iproute2 emits
// (["REACHABLE"]) and, defensively, a bare string ("REACHABLE").
func parseNeighborStates(raw json.RawMessage) []string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var list []string
	if err := json.Unmarshal(trimmed, &list); err == nil {
		return list
	}
	var single string
	if err := json.Unmarshal(trimmed, &single); err == nil {
		return strings.FieldsFunc(single, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t'
		})
	}
	return nil
}

var nudStates = map[string]bool{
	"REACHABLE": true, "STALE": true, "DELAY": true, "PROBE": true,
	"PERMANENT": true, "NOARP": true, "FAILED": true, "INCOMPLETE": true,
}

func classifyNeighborState(tokens []string) (string, []string) {
	states := make([]string, 0, len(tokens))
	primary := ""
	for _, token := range tokens {
		up := strings.ToUpper(strings.TrimSpace(token))
		if up == "" {
			continue
		}
		states = append(states, up)
		if primary == "" && nudStates[up] {
			primary = up
		}
	}
	if primary == "" {
		if len(states) > 0 {
			primary = states[0]
		} else {
			primary = "UNKNOWN"
		}
	}
	if len(states) == 0 {
		states = nil
	}
	return primary, states
}

// parseProcNetARP parses /proc/net/arp:
//
//	IP address       HW type     Flags       HW address            Mask     Device
//	192.168.10.101   0x1         0x2         aa:bb:cc:dd:ee:01     *        br0
//
// Flags bit 0x2 is ATF_COM (a complete entry with a resolved hardware address).
// procfs has no NUD state, so State is COMPLETE or INCOMPLETE only.
func parseProcNetARP(data []byte) []Neighbor {
	items := []Neighbor{}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if i == 0 && len(fields) >= 2 && strings.EqualFold(fields[0], "IP") && strings.EqualFold(fields[1], "address") {
			continue
		}
		if len(fields) < 6 {
			continue
		}
		ip, family, ok := canonicalIP(fields[0])
		if !ok || family != "ipv4" {
			continue
		}
		flagText := strings.ToLower(strings.TrimSpace(fields[2]))
		flagText = strings.TrimPrefix(flagText, "0x")
		flags, err := strconv.ParseUint(flagText, 16, 32)
		if err != nil {
			continue
		}
		neighbor := Neighbor{
			IP:     ip,
			Family: "ipv4",
			Dev:    fields[5],
			State:  "INCOMPLETE",
			Source: "proc",
		}
		if mac, ok := normalizeMAC(fields[3]); ok && mac != "00:00:00:00:00:00" {
			neighbor.MAC = mac
		}
		if flags&0x2 != 0 {
			neighbor.State = "COMPLETE"
		}
		items = append(items, neighbor)
	}
	return items
}

// finalizeNeighbors deduplicates by (IP, dev), sorts deterministically and
// applies MaxNeighbors.
func finalizeNeighbors(facts *NeighborFacts, items []Neighbor) {
	seen := make(map[string]bool, len(items))
	deduped := make([]Neighbor, 0, len(items))
	for _, item := range items {
		key := item.IP + "|" + item.Dev
		if seen[key] {
			continue
		}
		seen[key] = true
		deduped = append(deduped, item)
	}
	sort.SliceStable(deduped, func(i, j int) bool {
		if deduped[i].Family != deduped[j].Family {
			return familyRank(deduped[i].Family) < familyRank(deduped[j].Family)
		}
		ai, aerr := netip.ParseAddr(deduped[i].IP)
		aj, jerr := netip.ParseAddr(deduped[j].IP)
		if aerr == nil && jerr == nil && ai != aj {
			return ai.Less(aj)
		}
		if deduped[i].IP != deduped[j].IP {
			return deduped[i].IP < deduped[j].IP
		}
		return deduped[i].Dev < deduped[j].Dev
	})
	if len(deduped) > MaxNeighbors {
		deduped = deduped[:MaxNeighbors]
		facts.Truncated = true
	}
	facts.Items = deduped
}
