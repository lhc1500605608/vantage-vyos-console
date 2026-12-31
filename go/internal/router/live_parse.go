package router

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"vantage/internal/changes"
)

// This file ports the running-config parsers from server/routers/live.ts.

type configMap = map[string]any

func asObj(value any) configMap {
	if obj, ok := value.(map[string]any); ok && obj != nil {
		return obj
	}
	return configMap{}
}

func asList(value any) []any {
	if value == nil {
		return []any{}
	}
	if list, ok := value.([]any); ok {
		return list
	}
	return []any{value}
}

func numberText(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		return v, true
	case json.Number:
		return v.String(), true
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64), true
	case float32:
		return strconv.FormatFloat(float64(v), 'f', -1, 32), true
	case int:
		return strconv.Itoa(v), true
	case int64:
		return strconv.FormatInt(v, 10), true
	case bool:
		return strconv.FormatBool(v), true
	}
	return "", false
}

func asString(value any) *string {
	if list, ok := value.([]any); ok {
		if len(list) == 0 {
			return nil
		}
		return asString(list[0])
	}
	if text, ok := numberText(value); ok {
		return &text
	}
	return nil
}

func asStringList(value any) []string {
	out := []string{}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case nil:
		case []any:
			for _, item := range x {
				walk(item)
			}
		case map[string]any:
			keys := make([]string, 0, len(x))
			for key := range x {
				if key != "" {
					keys = append(keys, key)
				}
			}
			sort.Strings(keys)
			out = append(out, keys...)
		default:
			if text, ok := numberText(x); ok {
				if text != "" {
					out = append(out, text)
				}
			}
		}
	}
	walk(value)
	return out
}

func asAddress(value any) *string {
	if s, ok := value.(string); ok {
		return &s
	}
	if obj, ok := value.(map[string]any); ok {
		addresses := make([]string, 0, len(obj))
		for key := range obj {
			addresses = append(addresses, key)
		}
		sort.Strings(addresses)
		if len(addresses) > 0 && strings.Contains(addresses[0], "/") {
			joined := strings.Join(addresses, ", ")
			joined = truncateRunes(joined, 220)
			return &joined
		}
		return asString(obj["address"])
	}
	return asString(value)
}

func has(obj configMap, key string) bool {
	_, ok := obj[key]
	return ok
}

type ruleTag struct {
	Description string
	ManagedBy   *string
	ClientID    *string
	GroupID     *string
}

var (
	securityTagPattern = regexp.MustCompile(`^\[VP:sec:([^\]]+)\]\s*`)
	clientTagPattern   = regexp.MustCompile(`^\[VP:client:([^\]]+)\]\s*`)
	scheduleTagPattern = regexp.MustCompile(`^\[VP:schedule:([^\]]+)\]\s*`)
)

func stripTag(raw string) ruleTag {
	if m := securityTagPattern.FindStringSubmatchIndex(raw); m != nil {
		group := raw[m[2]:m[3]]
		return ruleTag{Description: raw[m[1]:], ManagedBy: changes.Ptr("security"), ClientID: nil, GroupID: &group}
	}
	if m := clientTagPattern.FindStringSubmatchIndex(raw); m != nil {
		client := raw[m[2]:m[3]]
		return ruleTag{Description: raw[m[1]:], ManagedBy: changes.Ptr("client"), ClientID: &client, GroupID: nil}
	}
	if m := scheduleTagPattern.FindStringSubmatchIndex(raw); m != nil {
		client := raw[m[2]:m[3]]
		return ruleTag{Description: raw[m[1]:], ManagedBy: changes.Ptr("schedule"), ClientID: &client, GroupID: nil}
	}
	return ruleTag{Description: raw}
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// sortedKeysNumeric orders node keys that look like positive integers first by
// numeric value, then the rest lexicographically.
func sortedNumericKeys(m map[string]any) []string {
	keys := sortedKeys(m)
	sort.SliceStable(keys, func(i, j int) bool {
		a, errA := strconv.Atoi(keys[i])
		b, errB := strconv.Atoi(keys[j])
		if errA == nil && errB == nil {
			return a < b
		}
		return keys[i] < keys[j]
	})
	return keys
}

func parseInterfaces(config configMap) []changes.InterfaceInfo {
	result := []changes.InterfaceInfo{}
	interfaces := asObj(config["interfaces"])
	for _, ifaceType := range sortedKeys(interfaces) {
		rawNodes := interfaces[ifaceType]
		nodes := asObj(rawNodes)
		for _, name := range sortedKeys(nodes) {
			node := asObj(nodes[name])
			if name == "" || len(node) == 0 {
				continue
			}
			disabled := has(node, "disable")
			addresses := []string{}
			for _, raw := range asList(node["address"]) {
				if s := asString(raw); s != nil && *s != "" {
					addresses = append(addresses, *s)
				}
			}
			defaultMTU := 1500
			if ifaceType == "wireguard" {
				defaultMTU = 1420
			}
			mtuText := asString(node["mtu"])
			mtuValue := float64(defaultMTU)
			if mtuText != nil {
				if parsed, err := strconv.ParseFloat(strings.TrimSpace(*mtuText), 64); err == nil {
					mtuValue = parsed
				} else {
					mtuValue = -1 // NaN equivalent: invalid -> default
				}
			}
			speed := 0.0
			if speedText := asString(node["speed"]); speedText != nil {
				if parsed, err := strconv.ParseFloat(strings.TrimSpace(*speedText), 64); err == nil {
					speed = parsed
				}
			}
			mtu := 1500
			if mtuValue > 0 {
				mtu = int(mtuValue)
			}
			var speedPtr *int
			if speed > 0 {
				v := int(speed)
				speedPtr = &v
			}
			description := ""
			if d := asString(node["description"]); d != nil {
				description = *d
			}
			mac := asString(node["hw-id"])
			if mac == nil {
				mac = asString(node["mac"])
			}
			operStatus := "unknown"
			if disabled {
				operStatus = "down"
			}
			result = append(result, changes.InterfaceInfo{
				Name: name, Type: ifaceType, Description: description, Addresses: addresses,
				Mac: mac, MTU: mtu, SpeedMbps: speedPtr, AdminUp: !disabled, OperStatus: operStatus,
			})
		}
	}
	typeOrder := func(ifaceType string) int {
		switch ifaceType {
		case "ethernet":
			return 0
		case "wireguard":
			return 1
		}
		return -1
	}
	sort.SliceStable(result, func(i, j int) bool {
		a, b := typeOrder(result[i].Type), typeOrder(result[j].Type)
		if a != b {
			return a < b
		}
		return result[i].Name < result[j].Name
	})
	return result
}

// parseWireGuard mirrors parseWireGuard in server/routers/live.ts.
func parseWireGuard(config configMap, mode string) *changes.WireGuardData {
	interfaces := []changes.WireGuardInterface{}
	nodes := asObj(asObj(config["interfaces"])["wireguard"])
	for _, name := range sortedKeys(nodes) {
		node := asObj(nodes[name])
		var listenPort *int
		rawPort := asString(node["port"])
		if rawPort == nil {
			rawPort = asString(node["listen-port"])
		}
		if rawPort != nil {
			if v, err := strconv.Atoi(strings.TrimSpace(*rawPort)); err == nil && v >= 1 && v <= 65535 {
				listenPort = &v
			}
		}
		var mtu *int
		if mtuText := asString(node["mtu"]); mtuText != nil {
			if v, err := strconv.Atoi(strings.TrimSpace(*mtuText)); err == nil && v > 0 {
				mtu = &v
			}
		}
		privateKeyConfigured := has(node, "private-key")
		var publicKey *string
		if privateKeyConfigured {
			if configured := asString(node["private-key"]); configured != nil && changes.ValidateWireGuardKey(*configured) {
				if derived, err := changes.DeriveWireGuardPublicKey(*configured); err == nil {
					publicKey = &derived
				}
			}
		}
		peers := []changes.WireGuardPeer{}
		peerNodes := asObj(node["peer"])
		for _, peerName := range sortedKeys(peerNodes) {
			peer := asObj(peerNodes[peerName])
			var keepalive *int
			if raw := asString(peer["persistent-keepalive"]); raw != nil && allDigits(*raw) {
				if v, err := strconv.Atoi(*raw); err == nil && v > 0 && v <= 65535 {
					keepalive = &v
				}
			}
			endpointHost := asString(peer["address"])
			if endpointHost == nil {
				endpointHost = asString(peer["host-name"])
			}
			if endpointHost == nil {
				endpointHost = asString(peer["hostname"])
			}
			endpointPort := 0
			if raw := asString(peer["port"]); raw != nil && allDigits(*raw) {
				if v, err := strconv.Atoi(*raw); err == nil {
					endpointPort = v
				}
			}
			var endpoint *string
			if endpointHost != nil && *endpointHost != "" && endpointPort >= 1 && endpointPort <= 65535 {
				host := *endpointHost
				if strings.Contains(host, ":") {
					host = "[" + host + "]"
				}
				combined := host + ":" + strconv.Itoa(endpointPort)
				endpoint = &combined
			} else if legacy := asString(peer["endpoint"]); legacy != nil && *legacy != "" {
				endpoint = legacy
			}
			description := ""
			if d := asString(peer["description"]); d != nil {
				description = *d
			}
			public := ""
			if p := asString(peer["public-key"]); p != nil {
				public = *p
			}
			peers = append(peers, changes.WireGuardPeer{
				Name: peerName, Description: description, PublicKey: public,
				PresharedKeyConfigured: has(peer, "preshared-key") || has(peer, "pre-shared-key"),
				Endpoint:               endpoint, AllowedIPs: asStringList(peer["allowed-ips"]), PersistentKeepalive: keepalive,
				Enabled: !has(peer, "disable"), LatestHandshakeAt: nil, RxBytes: nil, TxBytes: nil,
			})
		}
		sort.SliceStable(peers, func(i, j int) bool { return peers[i].Name < peers[j].Name })
		description := ""
		if d := asString(node["description"]); d != nil {
			description = *d
		}
		interfaces = append(interfaces, changes.WireGuardInterface{
			Name: name, Description: description, Addresses: asStringList(node["address"]),
			ListenPort: listenPort, MTU: mtu, PrivateKeyConfigured: privateKeyConfigured,
			PublicKey: publicKey, Enabled: !has(node, "disable"), Peers: peers,
		})
	}
	sort.SliceStable(interfaces, func(i, j int) bool { return interfaces[i].Name < interfaces[j].Name })
	return &changes.WireGuardData{
		Mode: mode, Interfaces: interfaces,
		Notices: []string{"WireGuard 接口与对等端来自配置；握手与流量未知。"},
	}
}

var aliasTypeOrder = []string{changes.AliasTypeAddress, changes.AliasTypeNetwork, changes.AliasTypePort, changes.AliasTypeMac}

func asAliasRefs(value any) []changes.FirewallAliasRef {
	group := asObj(value)
	refs := []changes.FirewallAliasRef{}
	for _, aliasType := range aliasTypeOrder {
		meta := changes.FirewallAliasVyos[aliasType]
		if name := asString(group[meta.Group]); name != nil && *name != "" {
			refs = append(refs, changes.FirewallAliasRef{Type: aliasType, Name: *name})
		}
	}
	return refs
}

func parseFirewallAliases(config configMap) []changes.FirewallAlias {
	groups := asObj(asObj(config["firewall"])["group"])
	aliases := []changes.FirewallAlias{}
	for _, aliasType := range aliasTypeOrder {
		meta := changes.FirewallAliasVyos[aliasType]
		nodes := asObj(groups[meta.Group])
		for _, name := range sortedKeys(nodes) {
			node := asObj(nodes[name])
			members := []string{}
			for _, raw := range asList(node[meta.Member]) {
				if s := asString(raw); s != nil && *s != "" {
					members = append(members, *s)
				}
			}
			description := ""
			if d := asString(node["description"]); d != nil {
				description = *d
			}
			aliases = append(aliases, changes.FirewallAlias{
				Name: name, Type: aliasType, Description: description, Members: members, UsedBy: 0, CreatedAt: nil,
			})
		}
	}
	sort.SliceStable(aliases, func(i, j int) bool { return aliases[i].Name < aliases[j].Name })
	return aliases
}

func liveAliasUsageCount(chains changes.FirewallSet, name string) int {
	count := 0
	for _, chain := range changes.ChainNames {
		cs := chains[chain]
		if cs == nil {
			continue
		}
		ruleSets := [][]changes.FirewallRule{cs.Rules}
		// IPv6 rules are read-only but still reference the shared groups.
		if cs.IPv6 != nil {
			ruleSets = append(ruleSets, cs.IPv6.Rules)
		}
		for _, rules := range ruleSets {
			for _, rule := range rules {
				for _, ref := range []*changes.FirewallAliasRef{rule.SourceGroup, rule.DestinationGroup, rule.SourcePortGroup, rule.DestinationPortGroup} {
					if ref != nil && ref.Name == name {
						count++
						break
					}
				}
			}
		}
	}
	return count
}

func emptyLiveChain(name string) *changes.FirewallChainState {
	return &changes.FirewallChainState{Name: name, DefaultAction: "accept", Rules: []changes.FirewallRule{}}
}

// firewallAliasTypeByGroup resolves a VyOS group node name to its alias type.
func firewallAliasTypeByGroup(group string) (string, bool) {
	for _, aliasType := range aliasTypeOrder {
		if changes.FirewallAliasVyos[aliasType].Group == group {
			return aliasType, true
		}
	}
	return "", false
}

// scalarStrings collects scalar string/number values from a config node,
// flattening VyOS multi-value arrays while ignoring flag (empty object) nodes.
func scalarStrings(value any) []string {
	out := []string{}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case nil:
		case []any:
			for _, item := range x {
				walk(item)
			}
		case map[string]any:
		default:
			if text, ok := numberText(x); ok && text != "" {
				out = append(out, text)
			}
		}
	}
	walk(value)
	return out
}

func sliceHasString(list []string, needle string) bool {
	for _, item := range list {
		if item == needle {
			return true
		}
	}
	return false
}

// firewallRuleKnownLeaves lists the rule attributes the writable model can
// express. Anything else marks the rule read-only instead of being dropped.
var firewallRuleKnownLeaves = map[string]bool{
	"action": true, "description": true, "protocol": true, "source": true, "destination": true,
	"inbound-interface": true, "state": true, "limit": true, "icmp": true, "icmpv6": true, "log": true, "disable": true,
}

// parseFirewallEndpoint parses a source/destination node. Multiple addresses and
// multiple groups of the same kind cannot be rebuilt by the draft model, so they
// are reported through add() while keeping the first values for display.
func parseFirewallEndpoint(raw any, label string, add func(string)) (address, port *string, hostGroup, portGroup *changes.FirewallAliasRef) {
	node, ok := raw.(map[string]any)
	if !ok {
		if raw != nil {
			add(label + ":malformed")
		}
		return
	}
	for _, key := range sortedKeys(node) {
		value := node[key]
		switch key {
		case "address":
			vals := scalarStrings(value)
			switch {
			case len(vals) == 0:
				add(label + ".address:invalid")
			case len(vals) == 1:
				address = changes.Ptr(vals[0])
			default:
				add(label + ".address:multiple")
				address = changes.Ptr(strings.Join(vals, ", "))
			}
		case "port":
			vals := scalarStrings(value)
			switch {
			case len(vals) == 0:
				add(label + ".port:invalid")
			case len(vals) == 1:
				port = changes.Ptr(vals[0])
			default:
				// VyOS port-multi lists are writable as a comma-separated value.
				port = changes.Ptr(strings.Join(vals, ","))
			}
		case "group":
			groupNode, ok := value.(map[string]any)
			if !ok || len(groupNode) == 0 {
				add(label + ".group:malformed")
				continue
			}
			for _, groupKey := range sortedKeys(groupNode) {
				aliasType, known := firewallAliasTypeByGroup(groupKey)
				if !known {
					add(label + ".group." + groupKey)
					continue
				}
				vals := scalarStrings(groupNode[groupKey])
				if len(vals) == 0 {
					add(label + ".group." + groupKey + ":invalid")
					continue
				}
				if len(vals) > 1 {
					add(label + ".group." + groupKey + ":multiple")
				}
				ref := &changes.FirewallAliasRef{Type: aliasType, Name: vals[0]}
				if aliasType == changes.AliasTypePort {
					if portGroup != nil {
						add(label + ".group:multiple-port-group")
						continue
					}
					portGroup = ref
				} else {
					if hostGroup != nil {
						add(label + ".group:multiple-host-group")
						continue
					}
					hostGroup = ref
				}
			}
		default:
			add(label + "." + key)
		}
	}
	return
}

// parseFirewallRuleNode converts one VyOS filter rule into the writable model.
// Attributes outside the model are never silently dropped: the rule is returned
// with ReadOnly=true, Unsupported codes and a readable reason so it is shown in
// the UI but cannot be edited, toggled or deleted through the console.
func parseFirewallRuleNode(family string, id int, raw any) changes.FirewallRule {
	unsupported := []string{}
	add := func(code string) {
		if !sliceHasString(unsupported, code) {
			unsupported = append(unsupported, code)
		}
	}
	node, isMap := raw.(map[string]any)
	if !isMap {
		node = configMap{}
		if raw != nil {
			add("rule:malformed")
		}
	}
	rule := changes.FirewallRule{
		ID: id, Action: "accept", Enabled: !has(node, "disable"), Log: has(node, "log"),
		Family: family, ConnectionState: []string{}, Unsupported: []string{},
	}
	descRaw := "规则 #" + strconv.Itoa(id)
	if rawDesc, ok := node["description"]; ok {
		vals := scalarStrings(rawDesc)
		switch {
		case len(vals) == 1:
			descRaw = vals[0]
		case len(vals) > 1:
			add("description:multiple")
			descRaw = vals[0]
		default:
			add("description:invalid")
		}
	}
	meta := stripTag(descRaw)
	rule.Description = meta.Description
	rule.ManagedBy, rule.ClientID, rule.GroupID = meta.ManagedBy, meta.ClientID, meta.GroupID

	if rawAction, ok := node["action"]; ok {
		vals := scalarStrings(rawAction)
		switch len(vals) {
		case 1:
			rule.Action = vals[0]
		case 0:
			add("action:invalid")
		default:
			add("action:multiple")
		}
	}
	if rule.Action != "accept" && rule.Action != "drop" && rule.Action != "reject" {
		add("action:" + rule.Action)
	}

	if rawProto, ok := node["protocol"]; ok {
		vals := scalarStrings(rawProto)
		switch len(vals) {
		case 1:
			rule.Protocol = changes.Ptr(vals[0])
			allowed := changes.IsWritableFirewallProtocol(vals[0])
			if family == changes.FirewallFamilyIPv6 {
				allowed = changes.IsWritableIPv6FirewallProtocol(vals[0])
			}
			if !allowed {
				add("protocol:" + vals[0])
			}
		case 0:
			add("protocol:invalid")
		default:
			add("protocol:multiple")
			rule.Protocol = changes.Ptr(strings.Join(vals, ","))
		}
	}

	if rawInbound, ok := node["inbound-interface"]; ok {
		if inboundNode, isMap := rawInbound.(map[string]any); isMap {
			for _, key := range sortedKeys(inboundNode) {
				vals := scalarStrings(inboundNode[key])
				switch key {
				case "name":
					switch len(vals) {
					case 1:
						rule.InboundInterface = changes.Ptr(vals[0])
					case 0:
						add("inbound-interface.name:invalid")
					default:
						add("inbound-interface.name:multiple")
						rule.InboundInterface = changes.Ptr(strings.Join(vals, ","))
					}
				case "group":
					switch len(vals) {
					case 1:
						rule.InboundInterfaceGroup = changes.Ptr(vals[0])
					case 0:
						add("inbound-interface.group:invalid")
					default:
						add("inbound-interface.group:multiple")
						rule.InboundInterfaceGroup = changes.Ptr(strings.Join(vals, ","))
					}
				default:
					add("inbound-interface." + key)
				}
			}
		} else {
			// Tolerate a scalar inbound-interface node the way NAT parsing does.
			vals := scalarStrings(rawInbound)
			if len(vals) == 1 {
				rule.InboundInterface = changes.Ptr(vals[0])
			} else {
				add("inbound-interface:malformed")
			}
		}
	}

	rule.Source, rule.SourcePort, rule.SourceGroup, rule.SourcePortGroup = parseFirewallEndpoint(node["source"], "source", add)
	rule.Destination, rule.DestinationPort, rule.DestinationGroup, rule.DestinationPortGroup = parseFirewallEndpoint(node["destination"], "destination", add)
	if family == changes.FirewallFamilyIPv6 {
		if rule.SourceGroup != nil {
			add("source.group")
		}
		if rule.DestinationGroup != nil {
			add("destination.group")
		}
		if rule.SourcePortGroup != nil {
			add("source.port-group")
		}
		if rule.DestinationPortGroup != nil {
			add("destination.port-group")
		}
		if rule.InboundInterfaceGroup != nil {
			add("inbound-interface.group")
		}
	}

	addState := func(value string) {
		if !changes.IsValidFirewallConnectionState(value) {
			add("state:" + value)
			return
		}
		if !sliceHasString(rule.ConnectionState, value) {
			rule.ConnectionState = append(rule.ConnectionState, value)
		}
	}
	if rawState, ok := node["state"]; ok {
		if stateNode, isMap := rawState.(map[string]any); isMap && len(stateNode) > 0 {
			for _, key := range sortedKeys(stateNode) {
				switch key {
				case "connection-state":
					vals := scalarStrings(stateNode[key])
					if len(vals) == 0 {
						add("state.connection-state:invalid")
					}
					for _, v := range vals {
						addState(v)
					}
				case "established", "related", "invalid", "new", "untracked":
					// Legacy VyOS syntax: state { established enable } → flag node.
					if flag := asObj(stateNode[key]); has(flag, "disable") {
						continue
					}
					addState(key)
				default:
					add("state." + key)
				}
			}
		} else {
			vals := scalarStrings(rawState)
			if len(vals) == 0 {
				add("state:malformed")
			}
			for _, v := range vals {
				addState(v)
			}
		}
	}

	if rawLimit, ok := node["limit"]; ok {
		limitNode, isMap := rawLimit.(map[string]any)
		if !isMap {
			add("limit:malformed")
		} else {
			for _, key := range sortedKeys(limitNode) {
				vals := scalarStrings(limitNode[key])
				switch key {
				case "rate":
					switch len(vals) {
					case 1:
						if changes.IsValidFirewallLimitRate(vals[0]) {
							rule.LimitRate = changes.Ptr(vals[0])
						} else {
							add("limit.rate:" + truncateRunes(vals[0], 40))
						}
					case 0:
						add("limit.rate:invalid")
					default:
						add("limit.rate:multiple")
					}
				case "burst":
					switch len(vals) {
					case 1:
						if n, err := strconv.Atoi(vals[0]); err == nil && changes.IsValidFirewallLimitBurst(n) {
							rule.LimitBurst = &n
						} else {
							add("limit.burst:" + truncateRunes(vals[0], 40))
						}
					case 0:
						add("limit.burst:invalid")
					default:
						add("limit.burst:multiple")
					}
				default:
					add("limit." + key)
				}
			}
		}
	}

	icmpKey := "icmp"
	rawIcmp, hasIcmp := node["icmp"]
	if family == changes.FirewallFamilyIPv6 {
		if _, hasModern := node["icmpv6"]; hasModern {
			if hasIcmp {
				add("icmp:ambiguous")
			} else {
				icmpKey, rawIcmp, hasIcmp = "icmpv6", node["icmpv6"], true
			}
		}
	} else if _, hasModern := node["icmpv6"]; hasModern {
		// IPv4 uses the icmp node; never silently absorb an IPv6-shaped condition.
		add("leaf:icmpv6")
	}
	if hasIcmp {
		icmpNode, isMap := rawIcmp.(map[string]any)
		if !isMap {
			add(icmpKey + ":malformed")
		} else {
			for _, key := range sortedKeys(icmpNode) {
				vals := scalarStrings(icmpNode[key])
				if len(vals) != 1 {
					if len(vals) > 1 {
						add(icmpKey + "." + key + ":multiple")
					} else {
						add(icmpKey + "." + key + ":invalid")
					}
					continue
				}
				switch key {
				case "type":
					if changes.IsValidFirewallIcmpNumber(vals[0]) {
						rule.IcmpType = changes.Ptr(vals[0])
					} else {
						add(icmpKey + ".type:" + truncateRunes(vals[0], 40))
					}
				case "code":
					if changes.IsValidFirewallIcmpNumber(vals[0]) {
						rule.IcmpCode = changes.Ptr(vals[0])
					} else {
						add(icmpKey + ".code:" + truncateRunes(vals[0], 40))
					}
				case "type-name":
					if changes.IsValidFirewallIcmpTypeName(vals[0]) {
						rule.IcmpTypeName = changes.Ptr(vals[0])
					} else {
						add(icmpKey + ".type-name:" + truncateRunes(vals[0], 40))
					}
				default:
					add(icmpKey + "." + key)
				}
			}
		}
	}

	// A log node carrying child options is not the valueless `log` flag the
	// write path emits; treat it as unsupported rather than dropping options.
	if logNode, isMap := node["log"].(map[string]any); isMap {
		for _, key := range sortedKeys(logNode) {
			add("log." + key)
		}
	}

	for _, key := range sortedKeys(node) {
		if !firewallRuleKnownLeaves[key] {
			add("leaf:" + key)
		}
	}

	rule.Unsupported = unsupported
	if len(unsupported) > 0 {
		rule.ReadOnly = true
		rule.ReadOnlyReason = changes.Ptr(changes.ReadOnlyReasonForUnsupported(unsupported))
	}
	return rule
}

func parseFirewallRules(chain, family string, filter configMap, notices *[]string) []changes.FirewallRule {
	rules := []changes.FirewallRule{}
	nodes := asObj(filter["rule"])
	for _, key := range sortedNumericKeys(nodes) {
		raw := nodes[key]
		id, err := strconv.Atoi(key)
		if err != nil || id <= 0 {
			*notices = append(*notices, fmt.Sprintf("规则 %s #%s 编号无效，未展示；配置保持不变。", chain, key))
			continue
		}
		rule := parseFirewallRuleNode(family, id, raw)
		if rule.ReadOnly {
			*notices = append(*notices, fmt.Sprintf("规则 %s #%d 含无法无损重建的配置（%s），已锁定为只读，不能编辑、启停或删除。", chain, id, strings.Join(rule.Unsupported, "、")))
		}
		rules = append(rules, rule)
	}
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
	return rules
}

// parseFirewall mirrors parseFirewall in server/routers/live.ts, extended to:
//   - parse production IPv4 conditions (inbound-interface, state, limit, icmp);
//   - keep unsupported IPv4 rules visible as read-only instead of skipping them;
//   - parse firewall ipv6 filter chains into the same lossless rule model.
func parseFirewall(config configMap) (changes.FirewallSet, []string) {
	chains := changes.FirewallSet{
		changes.ChainForward: emptyLiveChain(changes.ChainForward),
		changes.ChainInput:   emptyLiveChain(changes.ChainInput),
		changes.ChainOutput:  emptyLiveChain(changes.ChainOutput),
	}
	notices := []string{}
	ipv4 := asObj(asObj(config["firewall"])["ipv4"])
	ipv6 := asObj(asObj(config["firewall"])["ipv6"])
	for _, chain := range changes.ChainNames {
		filter := asObj(asObj(ipv4[chain])["filter"])
		if len(filter) > 0 {
			if def := asString(filter["default-action"]); def != nil {
				chains[chain].DefaultAction = *def
			}
			chains[chain].Rules = parseFirewallRules(chain, changes.FirewallFamilyIPv4, filter, &notices)
		}
		v6filter := asObj(asObj(ipv6[chain])["filter"])
		v6configured := len(v6filter) > 0
		v6default := "accept"
		v6rules := []changes.FirewallRule{}
		if v6configured {
			if def := asString(v6filter["default-action"]); def != nil {
				v6default = *def
			}
			v6rules = parseFirewallRules(chain, changes.FirewallFamilyIPv6, v6filter, &notices)
		}
		chains[chain].IPv6 = &changes.FirewallIPv6Chain{
			Configured: v6configured, DefaultAction: v6default, Rules: v6rules, ReadOnly: false,
		}
	}
	return chains, notices
}

func parseNat(config configMap) ([]changes.NatRule, changes.Masquerade) {
	rules := []changes.NatRule{}
	destination := asObj(asObj(asObj(config["nat"])["destination"])["rule"])
	for _, key := range sortedNumericKeys(destination) {
		id, err := strconv.Atoi(key)
		node := asObj(destination[key])
		if err != nil || id <= 0 || len(node) == 0 {
			continue
		}
		protocol := asString(node["protocol"])
		external := asString(asObj(node["destination"])["port"])
		internalAddress := asString(asObj(node["translation"])["address"])
		if external == nil || *external == "" || !allDigits(*external) || internalAddress == nil || *internalAddress == "" {
			continue
		}
		if protocol == nil || (*protocol != "tcp" && *protocol != "udp") {
			continue
		}
		inboundNode := node["inbound-interface"]
		inbound := asString(asObj(inboundNode)["name"])
		if inbound == nil {
			inbound = asString(inboundNode)
		}
		inboundValue := ""
		if inbound != nil {
			inboundValue = *inbound
		}
		externalPort, _ := strconv.Atoi(*external)
		internalPort := externalPort
		if raw := asString(asObj(node["translation"])["port"]); raw != nil && allDigits(*raw) {
			if v, err := strconv.Atoi(*raw); err == nil {
				internalPort = v
			}
		}
		description := fmt.Sprintf("端口转发 #%d", id)
		if d := asString(node["description"]); d != nil {
			description = *d
		}
		rules = append(rules, changes.NatRule{
			ID: id, Description: description, Protocol: *protocol, InboundInterface: inboundValue,
			ExternalPort: externalPort, InternalAddress: *internalAddress, InternalPort: internalPort,
			SourceCidr: asAddress(node["source"]), Enabled: !has(node, "disable"),
			Hits: nil, Bytes: nil, CreatedAt: nil,
		})
	}
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
	masquerade := changes.Masquerade{}
	sourceRules := asObj(asObj(asObj(config["nat"])["source"])["rule"])
	for _, key := range sortedNumericKeys(sourceRules) {
		node := asObj(sourceRules[key])
		if has(node, "disable") {
			continue
		}
		if addr := asString(asObj(node["translation"])["address"]); addr == nil || *addr != "masquerade" {
			continue
		}
		outbound := node["outbound-interface"]
		iface := asString(asObj(outbound)["name"])
		if iface == nil {
			iface = asString(outbound)
		}
		masquerade = changes.Masquerade{Enabled: true, InterfaceName: iface}
		break
	}
	return rules, masquerade
}

func parseRoutes(config configMap) []changes.StaticRoute {
	routes := []changes.StaticRoute{}
	nodes := asObj(asObj(asObj(config["protocols"])["static"])["route"])
	for _, destination := range sortedKeys(nodes) {
		node := asObj(nodes[destination])
		rawNextHop := node["next-hop"]
		nextHop := asString(rawNextHop)
		if nextHop == nil {
			if obj := asObj(rawNextHop); len(obj) > 0 {
				keys := sortedKeys(obj)
				nextHop = &keys[0]
			}
		}
		if !strings.Contains(destination, "/") || nextHop == nil || *nextHop == "" {
			continue
		}
		description := "静态路由"
		if d := asString(node["description"]); d != nil {
			description = *d
		}
		routes = append(routes, changes.StaticRoute{
			Destination: destination, NextHop: *nextHop, Description: description,
			Enabled: !has(node, "disable"), CreatedAt: nil,
		})
	}
	sort.SliceStable(routes, func(i, j int) bool { return routes[i].Destination < routes[j].Destination })
	return routes
}

func firstKey(m configMap) string {
	if len(m) == 0 {
		return ""
	}
	return sortedKeys(m)[0]
}

func valueList(value any) []string {
	out := []string{}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case nil:
		case []any:
			for _, item := range x {
				walk(item)
			}
		case map[string]any:
			out = append(out, sortedKeys(x)...)
		default:
			if text, ok := numberText(x); ok && text != "" {
				out = append(out, text)
			}
		}
	}
	walk(value)
	return out
}

type parsedDhcp struct {
	Pools        []changes.DhcpPool
	Reservations []changes.DhcpReservation
	DNSUpstreams []changes.DnsUpstream
	HostMappings []changes.StaticHostMapping
}

func parseDhcp(config configMap) parsedDhcp {
	pools := []changes.DhcpPool{}
	reservations := []changes.DhcpReservation{}
	shared := asObj(asObj(asObj(config["service"])["dhcp-server"])["shared-network-name"])
	for _, networkName := range sortedKeys(shared) {
		rawNetwork := shared[networkName]
		subnets := asObj(asObj(rawNetwork)["subnet"])
		for _, subnet := range sortedKeys(subnets) {
			node := asObj(subnets[subnet])
			var subnetID *int
			if sidRaw := asString(node["subnet-id"]); sidRaw != nil {
				if sid, err := strconv.Atoi(strings.TrimSpace(*sidRaw)); err == nil && sid > 0 {
					subnetID = &sid
				}
			}
			ranges := asObj(node["range"])
			rangeName := ""
			firstRange := configMap{}
			if len(ranges) > 0 {
				rangeName = sortedKeys(ranges)[0]
				firstRange = asObj(ranges[rangeName])
			}
			option := asObj(node["option"])
			nameServer := node["name-server"]
			if nameServer == nil {
				nameServer = option["name-server"]
			}
			dnsServers := valueList(nameServer)
			gateway := ""
			if g := asString(node["default-router"]); g != nil {
				gateway = *g
			}
			if gateway == "" {
				if g := asString(option["default-router"]); g != nil {
					gateway = *g
				}
			}
			if gateway == "" {
				gateway = firstKey(asObj(option["default-router"]))
			}
			if gateway == "" && len(dnsServers) > 0 {
				gateway = dnsServers[0]
			}
			leaseSeconds := 86400
			if leaseRaw := asString(node["lease"]); leaseRaw != nil {
				if v, err := strconv.ParseFloat(strings.TrimSpace(*leaseRaw), 64); err == nil {
					leaseSeconds = int(v)
				}
			}
			rangeStart, rangeEnd := "", ""
			if s := asString(firstRange["start"]); s != nil {
				rangeStart = *s
			}
			if s := asString(firstRange["stop"]); s != nil {
				rangeEnd = *s
			}
			pools = append(pools, changes.DhcpPool{
				ID: networkName + "-" + subnet, NetworkName: networkName, Subnet: subnet,
				SubnetID: subnetID, RangeName: rangeName,
				RangeStart: rangeStart, RangeEnd: rangeEnd, Gateway: gateway,
				DNSServers: dnsServers, LeaseTimeSeconds: leaseSeconds,
			})
			mappings := asObj(node["static-mapping"])
			for _, mappingID := range sortedKeys(mappings) {
				mapping := asObj(mappings[mappingID])
				ip := asString(mapping["ip-address"])
				mac := asString(mapping["mac-address"])
				if mac == nil {
					mac = asString(mapping["mac"])
				}
				if ip == nil || *ip == "" || mac == nil || *mac == "" {
					continue
				}
				hostname := mappingID
				if h := asString(mapping["hostname"]); h != nil {
					hostname = *h
				}
				reservations = append(reservations, changes.DhcpReservation{
					ID: mappingID, Hostname: hostname, IP: *ip, Mac: strings.ToUpper(*mac),
					NetworkName: networkName, Subnet: subnet, CreatedAt: nil,
				})
			}
		}
	}
	dnsUpstreams := []changes.DnsUpstream{}
	forwarding := asObj(asObj(asObj(config["service"])["dns"])["forwarding"])
	for _, raw := range asList(forwarding["name-server"]) {
		if address := asString(raw); address != nil && *address != "" {
			dnsUpstreams = append(dnsUpstreams, changes.DnsUpstream{
				Address: *address, Protocol: "UDP", LatencyMs: nil, Status: "unknown", Queries24h: nil,
			})
		}
	}
	hostMappings := []changes.StaticHostMapping{}
	staticHosts := asObj(asObj(asObj(config["system"])["static-host-mapping"])["host-name"])
	for _, hostName := range sortedKeys(staticHosts) {
		entry := asObj(staticHosts[hostName])
		inets := valueList(entry["inet"])
		if len(inets) == 0 || inets[0] == "" {
			continue
		}
		aliases := valueList(entry["alias"])
		if aliases == nil {
			aliases = []string{}
		}
		hostMappings = append(hostMappings, changes.StaticHostMapping{
			Hostname: hostName,
			IP:       inets[0],
			Aliases:  aliases,
		})
	}
	return parsedDhcp{Pools: pools, Reservations: reservations, DNSUpstreams: dnsUpstreams, HostMappings: hostMappings}
}

// activeBlocksFromChains mirrors activeBlocksFrom in server/routers/live.ts.
// Live blocks carry no createdAt because rule tags do not persist timestamps.
func activeBlocksFromChains(chains changes.FirewallSet) []changes.ActiveBlock {
	order := []string{}
	groups := map[string]*changes.ActiveBlock{}
	for _, chain := range changes.ChainNames {
		cs := chains[chain]
		if cs == nil {
			continue
		}
		for _, rule := range cs.Rules {
			if derefStr(rule.ManagedBy) != "security" || derefStr(rule.GroupID) == "" || !rule.Enabled || rule.Action != "drop" {
				continue
			}
			groupId := derefStr(rule.GroupID)
			block, ok := groups[groupId]
			if !ok {
				block = &changes.ActiveBlock{
					GroupID: groupId, IP: derefStr(rule.Source),
					Reason: blockedReasonPrefix.ReplaceAllString(rule.Description, ""),
					Rules:  []changes.ChainRuleRef{},
				}
				groups[groupId] = block
				order = append(order, groupId)
			}
			block.Rules = append(block.Rules, changes.ChainRuleRef{Chain: chain, ID: rule.ID})
		}
	}
	blocks := make([]changes.ActiveBlock, 0, len(order))
	for _, groupId := range order {
		block := groups[groupId]
		covered := map[string]bool{}
		for _, ref := range block.Rules {
			covered[ref.Chain] = true
		}
		missing := []string{}
		for _, required := range []string{changes.ChainForward, changes.ChainInput} {
			if !covered[required] {
				missing = append(missing, required)
			}
		}
		if len(missing) > 0 {
			block.Degraded = true
			warning := fmt.Sprintf("封禁不完整：规则组 %s 缺少 %s 链的 drop 规则；请解除后重新封禁。", block.GroupID, strings.Join(missing, "、"))
			block.Warning = &warning
		}
		blocks = append(blocks, *block)
	}
	return blocks
}

// reservedIDsFromConfig extracts identifiers present in the running config that
// the UI cannot represent, so new objects never overwrite them.
func reservedIDsFromConfig(config configMap) *changes.ReservedIDs {
	reserved := &changes.ReservedIDs{FirewallRules: map[string][]int{}}
	rawIpv4 := asObj(asObj(config["firewall"])["ipv4"])
	for _, chain := range changes.ChainNames {
		nodes := asObj(asObj(asObj(rawIpv4[chain])["filter"])["rule"])
		ids := []int{}
		for key := range nodes {
			if id, err := strconv.Atoi(key); err == nil && id > 0 {
				ids = append(ids, id)
			}
		}
		sort.Ints(ids)
		reserved.FirewallRules[chain] = ids
	}
	for key := range asObj(asObj(asObj(config["nat"])["destination"])["rule"]) {
		if id, err := strconv.Atoi(key); err == nil && id > 0 {
			reserved.NatRuleIDs = append(reserved.NatRuleIDs, id)
		}
	}
	sort.Ints(reserved.NatRuleIDs)
	for key := range asObj(asObj(asObj(config["protocols"])["static"])["route"]) {
		if strings.Contains(key, "/") {
			reserved.RouteDestinations = append(reserved.RouteDestinations, key)
		}
	}
	sort.Strings(reserved.RouteDestinations)
	return reserved
}
