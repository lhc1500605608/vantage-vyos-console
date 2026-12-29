package hostfacts

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// interfaceArgs is the fixed argv for `ip`. It asks for link details (carrier,
// linkinfo kind), 64-bit statistics and JSON for all interfaces, including
// bridges, PPPoE, tailscale and veth devices that have no VyOS config node.
var interfaceArgs = []string{"-d", "-s", "-j", "addr", "show"}

type rawAddrInfo struct {
	Family            string  `json:"family"`
	Local             string  `json:"local"`
	PrefixLen         *int    `json:"prefixlen"`
	Peer              string  `json:"peer"`
	Broadcast         string  `json:"broadcast"`
	Anycast           string  `json:"anycast"`
	Scope             string  `json:"scope"`
	Label             string  `json:"label"`
	Dynamic           bool    `json:"dynamic"`
	Deprecated        bool    `json:"deprecated"`
	Tentative         bool    `json:"tentative"`
	DadFailed         bool    `json:"dadfailed"`
	MngTmpAddr        bool    `json:"mngtmpaddr"`
	NoPrefixRoute     bool    `json:"noprefixroute"`
	Permanent         bool    `json:"permanent"`
	ValidLifeTime     *uint64 `json:"valid_life_time"`
	PreferredLifeTime *uint64 `json:"preferred_life_time"`
}

// rawCounters accepts both the historic iproute2 JSON stat names
// (overrun/mcast/collsns/carrier) and the names emitted by newer iproute2
// releases (over_errors/multicast/collisions/carrier_errors).
type rawCounters struct {
	Bytes         *uint64 `json:"bytes"`
	Packets       *uint64 `json:"packets"`
	Errors        *uint64 `json:"errors"`
	Dropped       *uint64 `json:"dropped"`
	Overrun       *uint64 `json:"overrun"`
	OverErrors    *uint64 `json:"over_errors"`
	Multicast     *uint64 `json:"mcast"`
	MulticastFull *uint64 `json:"multicast"`
	Collsns       *uint64 `json:"collsns"`
	Collisions    *uint64 `json:"collisions"`
	Carrier       *uint64 `json:"carrier"`
	CarrierErrors *uint64 `json:"carrier_errors"`
}

type rawInterfaceStats struct {
	Rx *rawCounters `json:"rx"`
	Tx *rawCounters `json:"tx"`
}

type rawInterface struct {
	IfIndex        int                `json:"ifindex"`
	IfName         string             `json:"ifname"`
	Flags          []string           `json:"flags"`
	MTU            *int               `json:"mtu"`
	OperState      string             `json:"operstate"`
	LinkType       string             `json:"link_type"`
	Address        string             `json:"address"`
	Master         string             `json:"master"`
	Carrier        *bool              `json:"carrier"`
	CarrierChanges *int64             `json:"carrier_changes"`
	AddrInfo       []rawAddrInfo      `json:"addr_info"`
	Stats64        *rawInterfaceStats `json:"stats64"`
	Stats          *rawInterfaceStats `json:"stats"`
	LinkInfo       *struct {
		InfoKind string `json:"info_kind"`
	} `json:"linkinfo"`
}

// Interfaces collects live interface state from the kernel. It never reads
// VyOS configuration and includes every interface the kernel exposes.
func (c *Collector) Interfaces(ctx context.Context) InterfaceFacts {
	facts := InterfaceFacts{Items: []Interface{}}
	outcome, err := c.runFixed(ctx, "ip addr", c.ipPaths, interfaceArgs)
	if msg := commandFailure("ip addr", outcome, err); msg != "" {
		facts.Errors = appendError(facts.Errors, msg)
		return facts
	}
	if len(outcome.Stdout) > MaxCommandOutputBytes {
		facts.Truncated = true
		facts.Errors = appendError(facts.Errors, fmt.Sprintf("ip addr: output exceeded %d bytes", MaxCommandOutputBytes))
		return facts
	}
	items, perr := parseInterfacesJSON([]byte(outcome.Stdout))
	if perr != nil {
		facts.Errors = appendError(facts.Errors, "ip addr: "+sanitizeLine(perr.Error(), 160))
		return facts
	}
	for i := range items {
		if items[i].Carrier == nil {
			items[i].Carrier = c.readCarrier(items[i].Name)
		}
		items[i].Up = deriveLinkUp(items[i].Carrier, items[i].LowerUp, items[i].OperState)
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].IfIndex != items[j].IfIndex {
			return items[i].IfIndex < items[j].IfIndex
		}
		return items[i].Name < items[j].Name
	})
	if len(items) > MaxInterfaces {
		items = items[:MaxInterfaces]
		facts.Truncated = true
	}
	facts.Available = true
	facts.Items = items
	return facts
}

func parseInterfacesJSON(data []byte) ([]Interface, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty output")
	}
	var raw []rawInterface
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return nil, fmt.Errorf("invalid JSON: %v", err)
	}
	items := make([]Interface, 0, len(raw))
	for _, entry := range raw {
		name := strings.TrimSpace(entry.IfName)
		if name == "" {
			continue
		}
		item := Interface{
			IfIndex:   entry.IfIndex,
			Name:      name,
			Addresses: []InterfaceAddress{},
		}
		if entry.Address != "" {
			if mac, ok := normalizeMAC(entry.Address); ok {
				item.MAC = mac
			} else {
				item.MAC = strings.ToLower(strings.TrimSpace(entry.Address))
			}
		}
		item.Master = strings.TrimSpace(entry.Master)
		item.LinkType = strings.TrimSpace(entry.LinkType)
		if entry.LinkInfo != nil {
			item.Kind = strings.TrimSpace(entry.LinkInfo.InfoKind)
		}
		item.MTU = entry.MTU
		item.OperState = strings.ToUpper(strings.TrimSpace(entry.OperState))
		item.Carrier = entry.Carrier
		if entry.Flags != nil {
			flags := make([]string, 0, len(entry.Flags))
			for _, flag := range entry.Flags {
				f := strings.ToUpper(strings.TrimSpace(flag))
				if f == "" {
					continue
				}
				flags = append(flags, f)
				switch f {
				case "UP":
					item.AdminUp = true
				case "LOWER_UP":
					item.LowerUp = boolPointer(true)
				}
			}
			item.Flags = flags
			if item.LowerUp == nil {
				item.LowerUp = boolPointer(false)
			}
		}
		for _, info := range entry.AddrInfo {
			if addr, ok := convertAddress(info); ok {
				item.Addresses = append(item.Addresses, addr)
			}
		}
		stats := entry.Stats64
		if stats == nil {
			stats = entry.Stats
		}
		if stats != nil && (stats.Rx != nil || stats.Tx != nil) {
			item.Stats = convertStats(stats)
		}
		items = append(items, item)
	}
	return items, nil
}

func convertAddress(raw rawAddrInfo) (InterfaceAddress, bool) {
	localRaw := strings.TrimSpace(raw.Local)
	if localRaw == "" {
		return InterfaceAddress{}, false
	}
	family := ""
	switch strings.ToLower(strings.TrimSpace(raw.Family)) {
	case "inet":
		family = "ipv4"
	case "inet6":
		family = "ipv6"
	}
	local := localRaw
	if canonical, inferred, ok := canonicalIP(localRaw); ok {
		local = canonical
		if family == "" {
			family = inferred
		}
	}
	if family == "" {
		return InterfaceAddress{}, false
	}
	addr := InterfaceAddress{
		Family:                   family,
		Local:                    local,
		CIDR:                     local,
		Peer:                     canonicalOrRaw(raw.Peer),
		Broadcast:                canonicalOrRaw(raw.Broadcast),
		Anycast:                  canonicalOrRaw(raw.Anycast),
		Scope:                    strings.ToLower(strings.TrimSpace(raw.Scope)),
		Label:                    strings.TrimSpace(raw.Label),
		Dynamic:                  raw.Dynamic,
		Deprecated:               raw.Deprecated,
		Tentative:                raw.Tentative,
		DadFailed:                raw.DadFailed,
		MngTmpAddr:               raw.MngTmpAddr,
		NoPrefixRte:              raw.NoPrefixRoute,
		ValidLifeTimeSeconds:     raw.ValidLifeTime,
		PreferredLifeTimeSeconds: raw.PreferredLifeTime,
	}
	maxPrefix := 128
	if family == "ipv4" {
		maxPrefix = 32
	}
	if raw.PrefixLen != nil && *raw.PrefixLen >= 0 && *raw.PrefixLen <= maxPrefix {
		prefix := *raw.PrefixLen
		addr.PrefixLen = &prefix
		addr.CIDR = fmt.Sprintf("%s/%d", local, prefix)
	}
	return addr, true
}

func canonicalOrRaw(raw string) string {
	value := strings.TrimSpace(raw)
	if value == "" {
		return ""
	}
	if canonical, _, ok := canonicalIP(value); ok {
		return canonical
	}
	return value
}

func convertStats(raw *rawInterfaceStats) *InterfaceStats {
	stats := &InterfaceStats{}
	if rx := raw.Rx; rx != nil {
		stats.RxBytes = counterValue(rx.Bytes)
		stats.RxPackets = counterValue(rx.Packets)
		stats.RxErrors = counterValue(rx.Errors)
		stats.RxDropped = counterValue(rx.Dropped)
		stats.RxOverrun = firstCounter(rx.Overrun, rx.OverErrors)
		stats.RxMulticast = firstCounter(rx.Multicast, rx.MulticastFull)
	}
	if tx := raw.Tx; tx != nil {
		stats.TxBytes = counterValue(tx.Bytes)
		stats.TxPackets = counterValue(tx.Packets)
		stats.TxErrors = counterValue(tx.Errors)
		stats.TxDropped = counterValue(tx.Dropped)
		stats.TxOverrun = firstCounter(tx.Overrun, tx.OverErrors)
		stats.TxCarrier = firstCounter(tx.Carrier, tx.CarrierErrors)
		stats.TxCollisions = firstCounter(tx.Collsns, tx.Collisions)
	}
	return stats
}

func counterValue(v *uint64) uint64 {
	if v == nil {
		return 0
	}
	return *v
}

// firstCounter returns the first non-nil counter, letting one logical field be
// parsed from either the old or the new iproute2 JSON key.
func firstCounter(values ...*uint64) uint64 {
	for _, v := range values {
		if v != nil {
			return *v
		}
	}
	return 0
}

// readCarrier reads /sys/class/net/<name>/carrier. Errors (including EINVAL
// while an interface is administratively down) leave carrier unknown (nil).
func (c *Collector) readCarrier(name string) *bool {
	if !safeFSName(name) {
		return nil
	}
	data, _, err := readFileLimited(c.fsys, "sys/class/net/"+name+"/carrier", 64)
	if err != nil {
		return nil
	}
	switch strings.TrimSpace(string(data)) {
	case "1":
		return boolPointer(true)
	case "0":
		return boolPointer(false)
	}
	return nil
}

// deriveLinkUp combines carrier, LOWER_UP and operstate into a single
// nullable "link is up" answer without inventing state.
func deriveLinkUp(carrier, lowerUp *bool, operState string) *bool {
	if carrier != nil {
		return boolPointer(*carrier)
	}
	if lowerUp != nil {
		return boolPointer(*lowerUp)
	}
	switch strings.ToUpper(strings.TrimSpace(operState)) {
	case "UP":
		return boolPointer(true)
	case "DOWN", "LOWERLAYERDOWN", "NOTPRESENT", "DORMANT", "TESTING":
		return boolPointer(false)
	}
	return nil
}

func boolPointer(v bool) *bool { return &v }
