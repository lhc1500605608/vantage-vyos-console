package router

import (
	"sort"
	"strconv"
	"strings"
)

// WanLoadBalancing is a read-only projection of VyOS `load-balancing wan`.
// It never generates configuration and intentionally does not expose script
// contents or arbitrary config values.
type WanLoadBalancing struct {
	ReadOnly                 bool                 `json:"readOnly"`
	Configured               bool                 `json:"configured"`
	DisableSourceNat         bool                 `json:"disableSourceNat"`
	StickyConnectionsInbound bool                 `json:"stickyConnectionsInbound"`
	FlushConnections         bool                 `json:"flushConnections"`
	InterfaceHealth          []WanInterfaceHealth `json:"interfaceHealth"`
	Rules                    []WanBalanceRule     `json:"rules"`
	Unsupported              []string             `json:"unsupported"`
	Notice                   string               `json:"notice"`
}

type WanInterfaceHealth struct {
	Interface    string          `json:"interface"`
	Nexthop      string          `json:"nexthop"`
	FailureCount *int            `json:"failureCount"`
	SuccessCount *int            `json:"successCount"`
	Tests        []WanHealthTest `json:"tests"`
}

type WanHealthTest struct {
	ID          int    `json:"id"`
	Type        string `json:"type"`
	Target      string `json:"target,omitempty"`
	RespTimeSec *int   `json:"respTimeSeconds,omitempty"`
	TTLLimit    *int   `json:"ttlLimit,omitempty"`
	Script      bool   `json:"customScript"`
}

type WanBalanceRule struct {
	ID                 int               `json:"id"`
	Description        string            `json:"description"`
	InboundInterface   string            `json:"inboundInterface"`
	Interfaces         []WanBalancePath  `json:"interfaces"`
	Protocol           string            `json:"protocol,omitempty"`
	Failover           bool              `json:"failover"`
	Exclude            bool              `json:"exclude"`
	PerPacketBalancing bool              `json:"perPacketBalancing"`
	Source             WanBalanceMatcher `json:"source"`
	Destination        WanBalanceMatcher `json:"destination"`
	Limit              *WanBalanceLimit  `json:"limit"`
	Unsupported        []string          `json:"unsupported"`
}

type WanBalancePath struct {
	Interface string `json:"interface"`
	Weight    *int   `json:"weight"`
}

type WanBalanceMatcher struct {
	Addresses []string `json:"addresses"`
	Ports     []string `json:"ports"`
	Groups    []string `json:"groups"`
}

type WanBalanceLimit struct {
	Rate      string `json:"rate,omitempty"`
	Burst     string `json:"burst,omitempty"`
	Period    string `json:"period,omitempty"`
	Threshold string `json:"threshold,omitempty"`
}

func safeWanString(raw any, max int) string {
	text := strings.TrimSpace(asStringValue(raw))
	if len(text) > max {
		text = text[:max]
	}
	text = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, text)
	return text
}

func asStringValue(raw any) string {
	switch value := raw.(type) {
	case string:
		return value
	case []any:
		parts := make([]string, 0, len(value))
		for _, entry := range value {
			if text := asStringValue(entry); text != "" {
				parts = append(parts, text)
			}
		}
		return strings.Join(parts, ",")
	case map[string]any:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		return strings.Join(keys, ",")
	default:
		return ""
	}
}

func wanOptionalInt(raw any, min, max int) *int {
	text := strings.TrimSpace(asStringValue(raw))
	if text == "" {
		return nil
	}
	value, err := strconv.Atoi(text)
	if err != nil || value < min || value > max {
		return nil
	}
	return &value
}

func parseWanMatcher(raw any) WanBalanceMatcher {
	out := WanBalanceMatcher{Addresses: []string{}, Ports: []string{}, Groups: []string{}}
	switch node := raw.(type) {
	case string:
		if value := safeWanString(node, 128); value != "" {
			out.Addresses = append(out.Addresses, value)
		}
	case map[string]any:
		out.Addresses = append(out.Addresses, valueList(node["address"])...)
		out.Ports = append(out.Ports, valueList(node["port"])...)
		if groups, ok := node["group"].(map[string]any); ok {
			keys := make([]string, 0, len(groups))
			for kind := range groups {
				keys = append(keys, kind)
			}
			sort.Strings(keys)
			for _, kind := range keys {
				for _, name := range valueList(groups[kind]) {
					out.Groups = append(out.Groups, kind+":"+name)
				}
			}
		}
	}
	for i := range out.Addresses {
		out.Addresses[i] = safeWanString(out.Addresses[i], 128)
	}
	for i := range out.Ports {
		out.Ports[i] = safeWanString(out.Ports[i], 90)
	}
	for i := range out.Groups {
		out.Groups[i] = safeWanString(out.Groups[i], 160)
	}
	return out
}

// parseWanLoadBalancing models the documented rolling syntax:
// interface-health <iface> nexthop/failure-count/success-count/test N {...}
// rule N inbound-interface/interface.../source/destination/failover/exclude/limit.
func parseWanLoadBalancing(config configMap) WanLoadBalancing {
	out := WanLoadBalancing{ReadOnly: true, Configured: false, InterfaceHealth: []WanInterfaceHealth{}, Rules: []WanBalanceRule{}, Unsupported: []string{},
		Notice: "只读解析 VyOS load-balancing wan；不修改探测目标、脚本、权重、主备或会话表。"}
	wan := asObj(asObj(config["load-balancing"])["wan"])
	if len(wan) == 0 {
		out.Notice = "运行配置中未发现 load-balancing wan；仅只读观测，不提供负载均衡写入。"
		return out
	}
	out.Configured = true
	out.DisableSourceNat = has(wan, "disable-source-nat")
	out.StickyConnectionsInbound = has(wan, "sticky-connections")
	out.FlushConnections = has(wan, "flush-connections")
	knownTop := map[string]bool{"interface-health": true, "rule": true, "disable-source-nat": true, "sticky-connections": true, "flush-connections": true, "hook": true}
	for key := range wan {
		if !knownTop[key] {
			out.Unsupported = append(out.Unsupported, "wan."+safeWanString(key, 48))
		}
	}
	if has(wan, "hook") {
		// Scripts are only recorded as configured; paths and code are never exposed.
		out.Unsupported = append(out.Unsupported, "hook.script-configured")
	}
	sort.Strings(out.Unsupported)

	health := asObj(wan["interface-health"])
	healthNames := make([]string, 0, len(health))
	for name := range health {
		healthNames = append(healthNames, name)
	}
	sort.Strings(healthNames)
	for _, name := range healthNames {
		node := asObj(health[name])
		item := WanInterfaceHealth{Interface: safeWanString(name, 64), Nexthop: safeWanString(node["nexthop"], 128), FailureCount: wanOptionalInt(node["failure-count"], 1, 10), SuccessCount: wanOptionalInt(node["success-count"], 1, 10), Tests: []WanHealthTest{}}
		tests := asObj(node["test"])
		for _, key := range sortedNumericKeys(tests) {
			id, err := strconv.Atoi(key)
			if err != nil {
				continue
			}
			testNode := asObj(tests[key])
			testItem := WanHealthTest{ID: id, Type: safeWanString(testNode["type"], 24), Target: safeWanString(testNode["target"], 128), RespTimeSec: wanOptionalInt(testNode["resp-time"], 1, 30), TTLLimit: wanOptionalInt(testNode["ttl-limit"], 1, 64)}
			if _, present := testNode["test-script"]; present {
				testItem.Script = true
			}
			if testItem.Type == "" {
				if testItem.Script {
					testItem.Type = "script"
				} else if testItem.Target != "" || testItem.RespTimeSec != nil {
					testItem.Type = "ping"
				} else if testItem.TTLLimit != nil {
					testItem.Type = "ttl"
				}
			}
			item.Tests = append(item.Tests, testItem)
		}
		out.InterfaceHealth = append(out.InterfaceHealth, item)
	}

	rules := asObj(wan["rule"])
	for _, key := range sortedNumericKeys(rules) {
		id, err := strconv.Atoi(key)
		if err != nil || id < 1 || id > 9999 {
			continue
		}
		node := asObj(rules[key])
		rule := WanBalanceRule{ID: id, Description: safeWanString(node["description"], 160), InboundInterface: safeWanString(node["inbound-interface"], 64), Interfaces: []WanBalancePath{}, Protocol: safeWanString(node["protocol"], 48), Failover: has(node, "failover"), Exclude: has(node, "exclude"), PerPacketBalancing: has(node, "per-packet-balancing"), Source: parseWanMatcher(node["source"]), Destination: parseWanMatcher(node["destination"]), Unsupported: []string{}}
		knownRule := map[string]bool{"description": true, "inbound-interface": true, "interface": true, "protocol": true, "failover": true, "exclude": true, "per-packet-balancing": true, "source": true, "destination": true, "limit": true}
		for field := range node {
			if !knownRule[field] {
				rule.Unsupported = append(rule.Unsupported, "rule."+safeWanString(field, 48))
			}
		}
		sort.Strings(rule.Unsupported)
		switch paths := node["interface"].(type) {
		case map[string]any:
			pathNames := make([]string, 0, len(paths))
			for name := range paths {
				pathNames = append(pathNames, name)
			}
			sort.Strings(pathNames)
			for _, name := range pathNames {
				pathNode := asObj(paths[name])
				rule.Interfaces = append(rule.Interfaces, WanBalancePath{Interface: safeWanString(name, 64), Weight: wanOptionalInt(pathNode["weight"], 1, 100000)})
			}
		case []any:
			for _, raw := range paths {
				if name := safeWanString(raw, 64); name != "" {
					rule.Interfaces = append(rule.Interfaces, WanBalancePath{Interface: name})
				}
			}
		case string:
			if paths != "" {
				rule.Interfaces = append(rule.Interfaces, WanBalancePath{Interface: safeWanString(paths, 64)})
			}
		}
		if limitNode, ok := node["limit"].(map[string]any); ok && len(limitNode) > 0 {
			rule.Limit = &WanBalanceLimit{Rate: safeWanString(limitNode["rate"], 24), Burst: safeWanString(limitNode["burst"], 24), Period: safeWanString(limitNode["period"], 24), Threshold: safeWanString(limitNode["threshold"], 24)}
		}
		out.Rules = append(out.Rules, rule)
	}
	return out
}
