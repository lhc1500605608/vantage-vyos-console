package hostfacts

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// routeArgs is the fixed argv per address family: all kernel tables (main,
// local, default and custom), including dynamic protocols.
func routeArgs(family string) []string {
	flag := "-4"
	if family == "ipv6" {
		flag = "-6"
	}
	return []string{flag, "-j", "route", "show", "table", "all"}
}

type rawNexthop struct {
	Gateway string   `json:"gateway"`
	Dev     string   `json:"dev"`
	Weight  int      `json:"weight"`
	Flags   []string `json:"flags"`
}

type rawRoute struct {
	Dst      string       `json:"dst"`
	Gateway  string       `json:"gateway"`
	Dev      string       `json:"dev"`
	Protocol string       `json:"protocol"`
	Scope    string       `json:"scope"`
	PrefSrc  string       `json:"prefsrc"`
	Metric   *int         `json:"metric"`
	Table    string       `json:"table"`
	Type     string       `json:"type"`
	Flags    []string     `json:"flags"`
	Pref     string       `json:"pref"`
	Expires  *int64       `json:"expires"`
	MTU      *int         `json:"mtu"`
	Nexthops []rawNexthop `json:"nexthops"`
}

// Routes collects the actual kernel routing tables for IPv4 and IPv6. The two
// families are independent: one failing still leaves the other available, with
// the failure recorded in Errors.
func (c *Collector) Routes(ctx context.Context) RouteFacts {
	facts := RouteFacts{Items: []Route{}}
	succeeded := 0
	for _, family := range []string{"ipv4", "ipv6"} {
		name := "ip " + family + " route"
		outcome, err := c.runFixed(ctx, name, c.ipPaths, routeArgs(family))
		if msg := commandFailure(name, outcome, err); msg != "" {
			facts.Errors = appendError(facts.Errors, msg)
			continue
		}
		if len(outcome.Stdout) > MaxCommandOutputBytes {
			facts.Truncated = true
			facts.Errors = appendError(facts.Errors, fmt.Sprintf("%s: output exceeded %d bytes", name, MaxCommandOutputBytes))
			continue
		}
		items, perr := parseRoutesJSON([]byte(outcome.Stdout), family)
		if perr != nil {
			facts.Errors = appendError(facts.Errors, name+": "+sanitizeLine(perr.Error(), 160))
			continue
		}
		succeeded++
		facts.Items = append(facts.Items, items...)
	}
	facts.Available = succeeded > 0
	sort.SliceStable(facts.Items, func(i, j int) bool { return routeLess(&facts.Items[i], &facts.Items[j]) })
	if len(facts.Items) > MaxRoutes {
		facts.Items = facts.Items[:MaxRoutes]
		facts.Truncated = true
	}
	if facts.Items == nil {
		facts.Items = []Route{}
	}
	return facts
}

func parseRoutesJSON(data []byte, family string) ([]Route, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty output")
	}
	var raw []rawRoute
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return nil, fmt.Errorf("invalid JSON: %v", err)
	}
	items := make([]Route, 0, len(raw))
	for _, entry := range raw {
		dst := strings.TrimSpace(entry.Dst)
		if dst == "" {
			continue
		}
		routeType := strings.ToLower(strings.TrimSpace(entry.Type))
		if routeType == "" {
			routeType = "unicast"
		}
		protocol := strings.ToLower(strings.TrimSpace(entry.Protocol))
		table := strings.TrimSpace(entry.Table)
		if table == "" {
			table = "main"
		}
		scope := strings.ToLower(strings.TrimSpace(entry.Scope))
		route := Route{
			Family:         family,
			Table:          table,
			Destination:    dst,
			Default:        isDefaultDestination(dst),
			Type:           routeType,
			Protocol:       protocol,
			Scope:          scope,
			Dev:            strings.TrimSpace(entry.Dev),
			Via:            canonicalOrRaw(entry.Gateway),
			PrefSrc:        canonicalOrRaw(entry.PrefSrc),
			Metric:         entry.Metric,
			Pref:           strings.TrimSpace(entry.Pref),
			ExpiresSeconds: entry.Expires,
			MTU:            entry.MTU,
		}
		for _, flag := range entry.Flags {
			if f := strings.ToLower(strings.TrimSpace(flag)); f != "" {
				route.Flags = append(route.Flags, f)
			}
		}
		hasGateway := route.Via != ""
		for _, nh := range entry.Nexthops {
			nexthop := RouteNexthop{
				Via:    canonicalOrRaw(nh.Gateway),
				Dev:    strings.TrimSpace(nh.Dev),
				Weight: nh.Weight,
			}
			for _, flag := range nh.Flags {
				if f := strings.ToLower(strings.TrimSpace(flag)); f != "" {
					nexthop.Flags = append(nexthop.Flags, f)
				}
			}
			if nexthop.Via != "" {
				hasGateway = true
			}
			route.Nexthops = append(route.Nexthops, nexthop)
		}
		route.Origin = classifyOrigin(route.Protocol, route.Scope, route.Type, route.Table, hasGateway)
		items = append(items, route)
	}
	return items, nil
}

func isDefaultDestination(dst string) bool {
	return dst == "default" || dst == "0.0.0.0/0" || dst == "::/0"
}

// classifyOrigin maps the kernel protocol to one of the user-facing route
// origins. Kernel-installed connected prefixes (unicast, no gateway, outside
// table local) are "connected"; other kernel entries such as local,
// broadcast, unreachable and blackhole routes are "kernel".
func classifyOrigin(protocol, scope, routeType, table string, hasGateway bool) RouteOrigin {
	switch strings.ToLower(protocol) {
	case "static", "boot":
		return RouteOriginStatic
	case "kernel":
		// IPv4 connected routes carry scope link; IPv6 connected routes often
		// have no scope at all. Both are unicast, gateway-less and outside the
		// local table. Other kernel entries (scope host, local, broadcast,
		// unreachable, blackhole) are reported as "kernel".
		if routeType == "unicast" && table != "local" && !hasGateway && (strings.ToLower(scope) == "" || strings.ToLower(scope) == "link") {
			return RouteOriginConnected
		}
		return RouteOriginKernel
	case "dhcp", "ra", "zebra", "bird", "bgp", "ospf", "ospf6", "rip", "ripng",
		"isis", "babel", "eigrp", "gated", "mrt", "xorp", "dnrouted", "ntk",
		"keepalived":
		return RouteOriginDynamic
	}
	return RouteOriginOther
}

func routeLess(a, b *Route) bool {
	if a.Family != b.Family {
		return familyRank(a.Family) < familyRank(b.Family)
	}
	if a.Table != b.Table {
		if a.Table == "main" {
			return true
		}
		if b.Table == "main" {
			return false
		}
		return a.Table < b.Table
	}
	if a.Default != b.Default {
		return a.Default
	}
	if a.Destination != b.Destination {
		return a.Destination < b.Destination
	}
	if (a.Metric == nil) != (b.Metric == nil) {
		return a.Metric != nil
	}
	if a.Metric != nil && *a.Metric != *b.Metric {
		return *a.Metric < *b.Metric
	}
	if a.Dev != b.Dev {
		return a.Dev < b.Dev
	}
	if a.Via != b.Via {
		return a.Via < b.Via
	}
	return a.Type < b.Type
}
