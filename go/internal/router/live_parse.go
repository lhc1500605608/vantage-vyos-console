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
		Notices: []string{"实时模式仅从运行配置读取 WireGuard 接口与对等端；握手时间、收发流量等运行时遥测尚未采集，相关字段显示为空。"},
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
		for _, rule := range cs.Rules {
			for _, ref := range []*changes.FirewallAliasRef{rule.SourceGroup, rule.DestinationGroup, rule.SourcePortGroup, rule.DestinationPortGroup} {
				if ref != nil && ref.Name == name {
					count++
					break
				}
			}
		}
	}
	return count
}

func emptyLiveChain(name string) *changes.FirewallChainState {
	return &changes.FirewallChainState{Name: name, DefaultAction: "accept", Rules: []changes.FirewallRule{}}
}

// parseFirewall mirrors parseFirewall in server/routers/live.ts.
func parseFirewall(config configMap) (changes.FirewallSet, []string) {
	chains := changes.FirewallSet{
		changes.ChainForward: emptyLiveChain(changes.ChainForward),
		changes.ChainInput:   emptyLiveChain(changes.ChainInput),
		changes.ChainOutput:  emptyLiveChain(changes.ChainOutput),
	}
	notices := []string{}
	ipv4 := asObj(asObj(config["firewall"])["ipv4"])
	for _, chain := range changes.ChainNames {
		filter := asObj(asObj(ipv4[chain])["filter"])
		if len(filter) == 0 {
			continue
		}
		if def := asString(filter["default-action"]); def != nil {
			chains[chain].DefaultAction = *def
		}
		rules := asObj(filter["rule"])
		for _, key := range sortedNumericKeys(rules) {
			id, err := strconv.Atoi(key)
			node := asObj(rules[key])
			if err != nil || id <= 0 || len(node) == 0 {
				continue
			}
			actionRaw := "accept"
			if a := asString(node["action"]); a != nil {
				actionRaw = *a
			}
			if actionRaw != "accept" && actionRaw != "drop" && actionRaw != "reject" {
				notices = append(notices, fmt.Sprintf("规则 %s #%s 使用了本控制台暂不支持的 action（%s），未在列表中展示。", chain, key, actionRaw))
				continue
			}
			descRaw := "规则 #" + key
			if d := asString(node["description"]); d != nil {
				descRaw = *d
			}
			meta := stripTag(descRaw)
			sourceNode := asObj(node["source"])
			destinationNode := asObj(node["destination"])
			sourceGroupRefs := asAliasRefs(sourceNode["group"])
			destinationGroupRefs := asAliasRefs(destinationNode["group"])
			var sourceHostGroup, destinationHostGroup, sourcePortGroup, destinationPortGroup *changes.FirewallAliasRef
			for i := range sourceGroupRefs {
				ref := sourceGroupRefs[i]
				if ref.Type != "port" && sourceHostGroup == nil {
					copyRef := ref
					sourceHostGroup = &copyRef
				}
				if ref.Type == "port" && sourcePortGroup == nil {
					copyRef := ref
					sourcePortGroup = &copyRef
				}
			}
			for i := range destinationGroupRefs {
				ref := destinationGroupRefs[i]
				if ref.Type != "port" && destinationHostGroup == nil {
					copyRef := ref
					destinationHostGroup = &copyRef
				}
				if ref.Type == "port" && destinationPortGroup == nil {
					copyRef := ref
					destinationPortGroup = &copyRef
				}
			}
			var sourcePort, destinationPort *string
			if asString(node["source"]) == nil {
				sourcePort = asString(sourceNode["port"])
			}
			if asString(node["destination"]) == nil {
				destinationPort = asString(destinationNode["port"])
			}
			chains[chain].Rules = append(chains[chain].Rules, changes.FirewallRule{
				ID: id, Description: meta.Description, Action: actionRaw,
				Protocol: asString(node["protocol"]),
				Source:   asAddress(node["source"]), SourcePort: sourcePort,
				Destination: asAddress(node["destination"]), DestinationPort: destinationPort,
				SourceGroup: sourceHostGroup, DestinationGroup: destinationHostGroup,
				SourcePortGroup: sourcePortGroup, DestinationPortGroup: destinationPortGroup,
				Enabled: !has(node, "disable"), Log: has(node, "log"),
				Hits: nil, Bytes: nil, LastHitAt: nil, CreatedAt: nil,
				ManagedBy: meta.ManagedBy, ClientID: meta.ClientID, GroupID: meta.GroupID,
			})
		}
		sort.SliceStable(chains[chain].Rules, func(i, j int) bool { return chains[chain].Rules[i].ID < chains[chain].Rules[j].ID })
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
			ranges := asObj(node["range"])
			firstRange := configMap{}
			if len(ranges) > 0 {
				firstRange = asObj(ranges[sortedKeys(ranges)[0]])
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
	return parsedDhcp{Pools: pools, Reservations: reservations, DNSUpstreams: dnsUpstreams}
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
			warning := fmt.Sprintf("封禁不完整：规则组 %s 缺少 %s 链的 drop 规则，未同时覆盖转发链与管理面入站链；请解除后重新封禁。", block.GroupID, strings.Join(missing, "、"))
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
