package changes

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// AliasMeta describes how one reusable firewall object type maps to VyOS groups.
type AliasMeta struct {
	Group  string
	Member string
	Label  string
}

// FirewallAliasVyos mirrors FIREWALL_ALIAS_VYOS in server/changes/operations.ts.
var FirewallAliasVyos = map[string]AliasMeta{
	AliasTypeAddress: {Group: "address-group", Member: "address", Label: "地址对象"},
	AliasTypeNetwork: {Group: "network-group", Member: "network", Label: "网段对象"},
	AliasTypePort:    {Group: "port-group", Member: "port", Label: "端口对象"},
	AliasTypeMac:     {Group: "mac-group", Member: "mac-address", Label: "MAC 对象"},
}

// ChainLabels holds the human-readable names of the three filter chains.
var ChainLabels = map[string]string{
	ChainForward: "转发过滤",
	ChainInput:   "管理面入站",
	ChainOutput:  "路由器出站",
}

// OperationDialect selects version-dependent VyOS leaf names.
type OperationDialect struct {
	// DHCPMacLeaf is "mac" for VyOS 2026.x and "mac-address" for older releases.
	DHCPMacLeaf string
}

func (d OperationDialect) dhcpMacLeaf() string {
	if d.DHCPMacLeaf == "" {
		return "mac"
	}
	return d.DHCPMacLeaf
}

func quoteValue(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "\\'") + "'"
}

func setOp(path []string, value ...string) VyosOp {
	op := VyosOp{Op: "set", Path: path}
	if len(value) > 0 {
		v := value[0]
		op.Value = &v
	}
	return op
}

func deleteOp(path []string) VyosOp {
	return VyosOp{Op: "delete", Path: path}
}

func clientUnblockRefs(p ClientUnblockPayload) ([]ClientRuleRef, error) {
	if len(p.Rules) == 0 {
		if p.RuleID < 1 || p.RuleID > 999999 {
			return nil, fmt.Errorf("invalid managed client rule id")
		}
		return []ClientRuleRef{{Chain: ChainForward, ID: p.RuleID, Family: FirewallFamilyIPv4}}, nil
	}
	refs := make([]ClientRuleRef, 0, len(p.Rules))
	seen := map[string]bool{}
	for _, ref := range p.Rules {
		family := normalizeFirewallFamily(ref.Family)
		if _, ok := ChainLabels[ref.Chain]; !ok || family == "" || ref.ID < 1 || ref.ID > 999999 {
			return nil, fmt.Errorf("invalid managed client rule reference")
		}
		key := family + ":" + ref.Chain + ":" + strconv.Itoa(ref.ID)
		if seen[key] {
			continue
		}
		seen[key] = true
		refs = append(refs, ClientRuleRef{Chain: ref.Chain, ID: ref.ID, Family: family})
	}
	if len(refs) == 0 {
		return nil, fmt.Errorf("no managed client rules to remove")
	}
	return refs, nil
}

func dhcpReservationBase(r DhcpReservation) []string {
	return []string{
		"service", "dhcp-server", "shared-network-name", r.NetworkName,
		"subnet", r.Subnet, "static-mapping", r.ID,
	}
}

func samePath(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func strDeref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func intDeref(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

// RouterRuleDescription tags managed rules so the console can recognise them
// after a restart or configuration re-read.
func RouterRuleDescription(rule FirewallRule) string {
	if strDeref(rule.ManagedBy) == "security" && strDeref(rule.GroupID) != "" {
		return "[VP:sec:" + strDeref(rule.GroupID) + "] " + rule.Description
	}
	if strDeref(rule.ManagedBy) == "client" && strDeref(rule.ClientID) != "" {
		return "[VP:client:" + strDeref(rule.ClientID) + "] " + rule.Description
	}
	return rule.Description
}

func aliasGroupMeta(ref *FirewallAliasRef) (AliasMeta, bool) {
	if ref == nil {
		return AliasMeta{}, false
	}
	meta, ok := FirewallAliasVyos[ref.Type]
	return meta, ok
}

func firewallRuleOps(chain string, rule FirewallRule) ([]VyosOp, error) {
	// Never emit operations for a rule that the model cannot rebuild
	// losslessly. PrepareChange rejects these with 409 READ_ONLY_RULE; this is
	// the second line of defence for any other caller.
	if reason := FirewallRuleReadOnlyReason(rule); reason != "" {
		return nil, fmt.Errorf("rule #%d is read-only and cannot be rebuilt losslessly: %s", rule.ID, reason)
	}
	family := normalizeFirewallFamily(rule.Family)
	if family == "" {
		return nil, fmt.Errorf("rule #%d has unsupported address family", rule.ID)
	}
	base := []string{"firewall", family, chain, "filter", "rule", strconv.Itoa(rule.ID)}
	icmpNode := "icmp"
	if family == FirewallFamilyIPv6 {
		icmpNode = "icmpv6"
	}
	appendPath := func(prefix []string, suffix ...string) []string {
		var out []string
		out = append(out, prefix...)
		out = append(out, suffix...)
		return out
	}
	ops := []VyosOp{
		setOp(appendPath(base, "action"), rule.Action),
		setOp(appendPath(base, "description"), RouterRuleDescription(rule)),
	}
	if v := strDeref(rule.Protocol); v != "" {
		ops = append(ops, setOp(appendPath(base, "protocol"), v))
	}
	if v := strDeref(rule.InboundInterface); v != "" {
		ops = append(ops, setOp(appendPath(base, "inbound-interface", "name"), v))
	}
	if v := strDeref(rule.InboundInterfaceGroup); v != "" {
		ops = append(ops, setOp(appendPath(base, "inbound-interface", "group"), v))
	}
	if v := strDeref(rule.Source); v != "" {
		ops = append(ops, setOp(appendPath(base, "source", "address"), v))
	}
	if v := strDeref(rule.SourcePort); v != "" {
		ops = append(ops, setOp(appendPath(base, "source", "port"), v))
	}
	if v := strDeref(rule.Destination); v != "" {
		ops = append(ops, setOp(appendPath(base, "destination", "address"), v))
	}
	if v := strDeref(rule.DestinationPort); v != "" {
		ops = append(ops, setOp(appendPath(base, "destination", "port"), v))
	}
	if rule.SourceGroup != nil {
		meta, ok := aliasGroupMeta(rule.SourceGroup)
		if !ok {
			return nil, fmt.Errorf("unsupported source group type %q", rule.SourceGroup.Type)
		}
		ops = append(ops, setOp(appendPath(base, "source", "group", meta.Group), rule.SourceGroup.Name))
	}
	if rule.DestinationGroup != nil {
		meta, ok := aliasGroupMeta(rule.DestinationGroup)
		if !ok {
			return nil, fmt.Errorf("unsupported destination group type %q", rule.DestinationGroup.Type)
		}
		ops = append(ops, setOp(appendPath(base, "destination", "group", meta.Group), rule.DestinationGroup.Name))
	}
	if rule.SourcePortGroup != nil {
		ops = append(ops, setOp(appendPath(base, "source", "group", "port-group"), rule.SourcePortGroup.Name))
	}
	if rule.DestinationPortGroup != nil {
		ops = append(ops, setOp(appendPath(base, "destination", "group", "port-group"), rule.DestinationPortGroup.Name))
	}
	for _, state := range rule.ConnectionState {
		ops = append(ops, setOp(appendPath(base, "state", "connection-state"), state))
	}
	if v := strDeref(rule.LimitRate); v != "" {
		ops = append(ops, setOp(appendPath(base, "limit", "rate"), v))
	}
	if rule.LimitBurst != nil {
		ops = append(ops, setOp(appendPath(base, "limit", "burst"), strconv.Itoa(*rule.LimitBurst)))
	}
	if v := strDeref(rule.IcmpType); v != "" {
		ops = append(ops, setOp(appendPath(base, icmpNode, "type"), v))
	}
	if v := strDeref(rule.IcmpCode); v != "" {
		ops = append(ops, setOp(appendPath(base, icmpNode, "code"), v))
	}
	if v := strDeref(rule.IcmpTypeName); v != "" {
		ops = append(ops, setOp(appendPath(base, icmpNode, "type-name"), v))
	}
	if rule.Log {
		ops = append(ops, setOp(appendPath(base, "log")))
	}
	if !rule.Enabled {
		ops = append(ops, setOp(appendPath(base, "disable")))
	}
	return ops, nil
}

// firewallRuleDiff mirrors firewallRuleOps line for line. It is only called
// for writable rules (PrepareChange and firewallRuleOps enforce that).
func firewallRuleDiff(chain string, rule FirewallRule, prefix string) []string {
	family := normalizeFirewallFamily(rule.Family)
	if family == "" {
		family = FirewallFamilyIPv4
	}
	base := "firewall " + family + " " + chain + " filter rule " + strconv.Itoa(rule.ID)
	icmpNode := "icmp"
	if family == FirewallFamilyIPv6 {
		icmpNode = "icmpv6"
	}
	lines := []string{prefix + " " + base + " action " + quoteValue(rule.Action), prefix + " " + base + " description " + quoteValue(RouterRuleDescription(rule))}
	if v := strDeref(rule.Protocol); v != "" {
		lines = append(lines, prefix+" "+base+" protocol "+quoteValue(v))
	}
	if v := strDeref(rule.InboundInterface); v != "" {
		lines = append(lines, prefix+" "+base+" inbound-interface name "+quoteValue(v))
	}
	if v := strDeref(rule.InboundInterfaceGroup); v != "" {
		lines = append(lines, prefix+" "+base+" inbound-interface group "+quoteValue(v))
	}
	if v := strDeref(rule.Source); v != "" {
		lines = append(lines, prefix+" "+base+" source address "+quoteValue(v))
	}
	if v := strDeref(rule.SourcePort); v != "" {
		lines = append(lines, prefix+" "+base+" source port "+quoteValue(v))
	}
	if v := strDeref(rule.Destination); v != "" {
		lines = append(lines, prefix+" "+base+" destination address "+quoteValue(v))
	}
	if v := strDeref(rule.DestinationPort); v != "" {
		lines = append(lines, prefix+" "+base+" destination port "+quoteValue(v))
	}
	if rule.SourceGroup != nil {
		if meta, ok := aliasGroupMeta(rule.SourceGroup); ok {
			lines = append(lines, prefix+" "+base+" source group "+meta.Group+" "+quoteValue(rule.SourceGroup.Name))
		}
	}
	if rule.DestinationGroup != nil {
		if meta, ok := aliasGroupMeta(rule.DestinationGroup); ok {
			lines = append(lines, prefix+" "+base+" destination group "+meta.Group+" "+quoteValue(rule.DestinationGroup.Name))
		}
	}
	if rule.SourcePortGroup != nil {
		lines = append(lines, prefix+" "+base+" source group port-group "+quoteValue(rule.SourcePortGroup.Name))
	}
	if rule.DestinationPortGroup != nil {
		lines = append(lines, prefix+" "+base+" destination group port-group "+quoteValue(rule.DestinationPortGroup.Name))
	}
	for _, state := range rule.ConnectionState {
		lines = append(lines, prefix+" "+base+" state connection-state "+quoteValue(state))
	}
	if v := strDeref(rule.LimitRate); v != "" {
		lines = append(lines, prefix+" "+base+" limit rate "+quoteValue(v))
	}
	if rule.LimitBurst != nil {
		lines = append(lines, prefix+" "+base+" limit burst "+quoteValue(strconv.Itoa(*rule.LimitBurst)))
	}
	if v := strDeref(rule.IcmpType); v != "" {
		lines = append(lines, prefix+" "+base+" "+icmpNode+" type "+quoteValue(v))
	}
	if v := strDeref(rule.IcmpCode); v != "" {
		lines = append(lines, prefix+" "+base+" "+icmpNode+" code "+quoteValue(v))
	}
	if v := strDeref(rule.IcmpTypeName); v != "" {
		lines = append(lines, prefix+" "+base+" "+icmpNode+" type-name "+quoteValue(v))
	}
	if rule.Log {
		lines = append(lines, prefix+" "+base+" log")
	}
	if !rule.Enabled {
		lines = append(lines, prefix+" "+base+" disable")
	}
	return lines
}

func wireGuardPeerBase(iface, name string) []string {
	return []string{"interfaces", "wireguard", iface, "peer", name}
}

func keepaliveValue(value *int) *int {
	if value != nil && *value > 0 {
		return value
	}
	return nil
}

var bracketedEndpoint = regexp.MustCompile(`^\[([^\]]+)\]:(.+)$`)

// wireGuardEndpointParts splits an endpoint into its host and port leaves.
func wireGuardEndpointParts(endpoint string) (leaf, host, port string) {
	if m := bracketedEndpoint.FindStringSubmatch(endpoint); m != nil && allDigits(m[2]) {
		host, port = m[1], m[2]
	} else {
		idx := strings.LastIndex(endpoint, ":")
		if idx < 0 {
			host, port = endpoint, ""
		} else {
			host, port = endpoint[:idx], endpoint[idx+1:]
		}
	}
	leaf = "host-name"
	if ipFamily(host) != 0 {
		leaf = "address"
	}
	return leaf, host, port
}

func wireGuardEndpointOps(base []string, endpoint string) []VyosOp {
	leaf, host, port := wireGuardEndpointParts(endpoint)
	return []VyosOp{setOp(appendCopy(base, leaf), host), setOp(appendCopy(base, "port"), port)}
}

func wireGuardEndpointDeletes(base []string, oldEndpoint string, newEndpoint *string) []VyosOp {
	if oldEndpoint == "" || (newEndpoint != nil && oldEndpoint == *newEndpoint) {
		return nil
	}
	leaf, _, _ := wireGuardEndpointParts(oldEndpoint)
	return []VyosOp{deleteOp(appendCopy(base, leaf)), deleteOp(appendCopy(base, "port"))}
}

func appendCopy(base []string, suffix ...string) []string {
	var out []string
	out = append(out, base...)
	out = append(out, suffix...)
	return out
}

func wireGuardPeerAddOps(iface string, peer WireGuardPeer) []VyosOp {
	base := wireGuardPeerBase(iface, peer.Name)
	ops := []VyosOp{setOp(appendCopy(base, "public-key"), peer.PublicKey)}
	for _, cidr := range peer.AllowedIPs {
		ops = append(ops, setOp(appendCopy(base, "allowed-ips"), cidr))
	}
	if peer.Description != "" {
		ops = append(ops, setOp(appendCopy(base, "description"), peer.Description))
	}
	if peer.Endpoint != nil && *peer.Endpoint != "" {
		ops = append(ops, wireGuardEndpointOps(base, *peer.Endpoint)...)
	}
	if ka := keepaliveValue(peer.PersistentKeepalive); ka != nil {
		ops = append(ops, setOp(appendCopy(base, "persistent-keepalive"), strconv.Itoa(*ka)))
	}
	return ops
}

func wireGuardPeerEditOps(iface string, peer, previous WireGuardPeer) []VyosOp {
	base := wireGuardPeerBase(iface, peer.Name)
	var ops []VyosOp
	previousEndpoint := strDeref(previous.Endpoint)
	nextEndpoint := peer.Endpoint
	if nextEndpoint != nil && *nextEndpoint == "" {
		nextEndpoint = nil
	}
	previousKeepalive := keepaliveValue(previous.PersistentKeepalive)
	nextKeepalive := keepaliveValue(peer.PersistentKeepalive)
	if previousEndpoint != "" {
		ops = append(ops, wireGuardEndpointDeletes(base, previousEndpoint, nextEndpoint)...)
	}
	if previousKeepalive != nil && (nextKeepalive == nil || *previousKeepalive != *nextKeepalive) {
		ops = append(ops, deleteOp(appendCopy(base, "persistent-keepalive")))
	}
	for _, cidr := range previous.AllowedIPs {
		if !containsString(peer.AllowedIPs, cidr) {
			ops = append(ops, deleteOp(appendCopy(base, "allowed-ips", cidr)))
		}
	}
	if previous.PublicKey != peer.PublicKey {
		ops = append(ops, setOp(appendCopy(base, "public-key"), peer.PublicKey))
	}
	if previous.Description != peer.Description {
		if peer.Description != "" {
			ops = append(ops, setOp(appendCopy(base, "description"), peer.Description))
		} else {
			ops = append(ops, deleteOp(appendCopy(base, "description")))
		}
	}
	for _, cidr := range peer.AllowedIPs {
		if !containsString(previous.AllowedIPs, cidr) {
			ops = append(ops, setOp(appendCopy(base, "allowed-ips"), cidr))
		}
	}
	endpointChanged := (nextEndpoint == nil && previousEndpoint != "") || (nextEndpoint != nil && *nextEndpoint != previousEndpoint)
	if endpointChanged && nextEndpoint != nil {
		ops = append(ops, wireGuardEndpointOps(base, *nextEndpoint)...)
	}
	if previousKeepalive != nil && nextKeepalive != nil && *previousKeepalive != *nextKeepalive {
		ops = append(ops, setOp(appendCopy(base, "persistent-keepalive"), strconv.Itoa(*nextKeepalive)))
	} else if previousKeepalive == nil && nextKeepalive != nil {
		ops = append(ops, setOp(appendCopy(base, "persistent-keepalive"), strconv.Itoa(*nextKeepalive)))
	}
	return ops
}

func wireGuardPeerAddDiff(iface string, peer WireGuardPeer) []string {
	base := "interfaces wireguard " + iface + " peer " + peer.Name
	lines := []string{"+ set " + base + " public-key " + quoteValue(peer.PublicKey)}
	for _, cidr := range peer.AllowedIPs {
		lines = append(lines, "+ set "+base+" allowed-ips "+quoteValue(cidr))
	}
	if peer.Description != "" {
		lines = append(lines, "+ set "+base+" description "+quoteValue(peer.Description))
	}
	if peer.Endpoint != nil && *peer.Endpoint != "" {
		leaf, host, port := wireGuardEndpointParts(*peer.Endpoint)
		lines = append(lines, "+ set "+base+" "+leaf+" "+quoteValue(host), "+ set "+base+" port "+quoteValue(port))
	}
	if ka := keepaliveValue(peer.PersistentKeepalive); ka != nil {
		lines = append(lines, "+ set "+base+" persistent-keepalive "+quoteValue(strconv.Itoa(*ka)))
	}
	return lines
}

// OperationsForAction renders the VyOS operations for an action.
func OperationsForAction(action Action, dialect OperationDialect) ([]VyosOp, error) {
	switch action.Type {
	case ActFirewallRuleAdd:
		var p FirewallRuleAddPayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		return firewallRuleOps(p.Rule.Chain, p.Rule.FirewallRule)
	case ActFirewallRuleEdit:
		var p FirewallRuleEditPayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		chain := p.Rule.Chain
		family := normalizeFirewallFamily(p.Rule.Family)
		if family == "" {
			return nil, fmt.Errorf("rule #%d has unsupported address family", p.Rule.ID)
		}
		ops := []VyosOp{deleteOp([]string{"firewall", family, chain, "filter", "rule", strconv.Itoa(p.Rule.ID)})}
		more, err := firewallRuleOps(chain, p.Rule.FirewallRule)
		if err != nil {
			return nil, err
		}
		return append(ops, more...), nil
	case ActFirewallDefaultSet:
		var p FirewallDefaultPayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		family := normalizeFirewallFamily(p.Family)
		if family == "" {
			return nil, fmt.Errorf("unsupported firewall address family")
		}
		return []VyosOp{setOp([]string{"firewall", family, p.Chain, "filter", "default-action"}, p.DefaultAction)}, nil
	case ActFirewallAliasAdd:
		var p FirewallAliasPayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		meta, ok := FirewallAliasVyos[p.Alias.Type]
		if !ok {
			return nil, fmt.Errorf("unsupported alias type %q", p.Alias.Type)
		}
		base := []string{"firewall", "group", meta.Group, p.Alias.Name}
		var ops []VyosOp
		if p.Alias.Description != "" {
			ops = append(ops, setOp(appendCopy(base, "description"), p.Alias.Description))
		}
		for _, member := range p.Alias.Members {
			ops = append(ops, setOp(appendCopy(base, meta.Member), member))
		}
		return ops, nil
	case ActFirewallAliasUpdate:
		var p FirewallAliasUpdatePayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		meta, ok := FirewallAliasVyos[p.Alias.Type]
		if !ok {
			return nil, fmt.Errorf("unsupported alias type %q", p.Alias.Type)
		}
		base := []string{"firewall", "group", meta.Group, p.Alias.Name}
		var ops []VyosOp
		if p.Alias.Description != p.Previous.Description {
			if p.Alias.Description != "" {
				ops = append(ops, setOp(appendCopy(base, "description"), p.Alias.Description))
			} else {
				ops = append(ops, deleteOp(appendCopy(base, "description")))
			}
		}
		for _, member := range p.Previous.Members {
			if !containsString(p.Alias.Members, member) {
				ops = append(ops, deleteOp(appendCopy(base, meta.Member, member)))
			}
		}
		for _, member := range p.Alias.Members {
			if !containsString(p.Previous.Members, member) {
				ops = append(ops, setOp(appendCopy(base, meta.Member), member))
			}
		}
		return ops, nil
	case ActFirewallAliasDelete:
		var p FirewallAliasPayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		meta, ok := FirewallAliasVyos[p.Alias.Type]
		if !ok {
			return nil, fmt.Errorf("unsupported alias type %q", p.Alias.Type)
		}
		return []VyosOp{deleteOp([]string{"firewall", "group", meta.Group, p.Alias.Name})}, nil
	case ActFirewallRuleToggle:
		var p FirewallRuleTogglePayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		family := normalizeFirewallFamily(p.Family)
		if family == "" {
			return nil, fmt.Errorf("unsupported firewall address family")
		}
		path := []string{"firewall", family, p.Chain, "filter", "rule", strconv.Itoa(p.ID), "disable"}
		if p.Enabled {
			return []VyosOp{deleteOp(path)}, nil
		}
		return []VyosOp{setOp(path)}, nil
	case ActFirewallRuleDelete:
		var p FirewallRuleDeletePayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		family := normalizeFirewallFamily(p.Family)
		if family == "" {
			return nil, fmt.Errorf("unsupported firewall address family")
		}
		return []VyosOp{deleteOp([]string{"firewall", family, p.Chain, "filter", "rule", strconv.Itoa(p.ID)})}, nil
	case ActNatRuleAdd:
		var p NatRulePayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		rule := p.Rule
		base := []string{"nat", "destination", "rule", strconv.Itoa(rule.ID)}
		ops := []VyosOp{
			setOp(appendCopy(base, "description"), rule.Description),
			setOp(appendCopy(base, "inbound-interface", "name"), rule.InboundInterface),
			setOp(appendCopy(base, "protocol"), rule.Protocol),
			setOp(appendCopy(base, "destination", "port"), strconv.Itoa(rule.ExternalPort)),
			setOp(appendCopy(base, "translation", "address"), rule.InternalAddress),
			setOp(appendCopy(base, "translation", "port"), strconv.Itoa(rule.InternalPort)),
		}
		if v := strDeref(rule.SourceCidr); v != "" {
			ops = append(ops, setOp(appendCopy(base, "source", "address"), v))
		}
		if !rule.Enabled {
			ops = append(ops, setOp(appendCopy(base, "disable")))
		}
		return ops, nil
	case ActNatRuleToggle:
		var p NatRuleTogglePayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		toggleOp := func(path []string) VyosOp {
			if p.Enabled {
				return deleteOp(path)
			}
			return setOp(path)
		}
		ops := []VyosOp{toggleOp([]string{"nat", "destination", "rule", strconv.Itoa(p.ID), "disable"})}
		for _, id := range p.CompanionDnatIDs {
			ops = append(ops, toggleOp([]string{"nat", "destination", "rule", strconv.Itoa(id), "disable"}))
		}
		for _, id := range p.CompanionSnatIDs {
			ops = append(ops, toggleOp([]string{"nat", "source", "rule", strconv.Itoa(id), "disable"}))
		}
		for _, id := range p.CompanionFirewallIDs {
			ops = append(ops, toggleOp([]string{"firewall", "ipv4", ChainForward, "filter", "rule", strconv.Itoa(id), "disable"}))
		}
		return ops, nil
	case ActNatRuleDelete:
		var p NatRuleDeletePayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		ops := []VyosOp{deleteOp([]string{"nat", "destination", "rule", strconv.Itoa(p.ID)})}
		for _, id := range p.CompanionDnatIDs {
			ops = append(ops, deleteOp([]string{"nat", "destination", "rule", strconv.Itoa(id)}))
		}
		for _, id := range p.CompanionSnatIDs {
			ops = append(ops, deleteOp([]string{"nat", "source", "rule", strconv.Itoa(id)}))
		}
		for _, id := range p.CompanionFirewallIDs {
			ops = append(ops, deleteOp([]string{"firewall", "ipv4", ChainForward, "filter", "rule", strconv.Itoa(id)}))
		}
		return ops, nil
	case ActRouteAdd:
		var p RoutePayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		route := p.Route
		base := []string{"protocols", "static", "route", route.Destination}
		ops := []VyosOp{setOp(appendCopy(base, "next-hop"), route.NextHop)}
		if route.Description != "" {
			ops = append(ops, setOp(appendCopy(base, "description"), route.Description))
		}
		if !route.Enabled {
			ops = append(ops, setOp(appendCopy(base, "disable")))
		}
		return ops, nil
	case ActRouteToggle:
		var p RouteTogglePayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		path := []string{"protocols", "static", "route", p.Destination, "disable"}
		if p.Enabled {
			return []VyosOp{deleteOp(path)}, nil
		}
		return []VyosOp{setOp(path)}, nil
	case ActRouteDelete:
		var p RouteDeletePayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		return []VyosOp{deleteOp([]string{"protocols", "static", "route", p.Destination})}, nil
	case ActInterfaceAdminSet, ActInterfaceVirtualCreate, ActInterfaceVirtualDelete, ActInterfaceBridgeMemberSet:
		return interfaceWriteOps(action)
	case ActInterfaceDescSet:
		var p InterfaceDescriptionPayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		path := []string{"interfaces", p.Type, p.Name, "description"}
		if p.Description != "" {
			return []VyosOp{setOp(path, p.Description)}, nil
		}
		return []VyosOp{deleteOp(path)}, nil
	case ActClientBlock:
		var p ClientBlockPayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		return firewallRuleOps(ChainForward, p.Rule.FirewallRule)
	case ActClientUnblock:
		var p ClientUnblockPayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		refs, err := clientUnblockRefs(p)
		if err != nil {
			return nil, err
		}
		ops := make([]VyosOp, 0, len(refs))
		for _, ref := range refs {
			ops = append(ops, deleteOp([]string{"firewall", ref.Family, ref.Chain, "filter", "rule", strconv.Itoa(ref.ID)}))
		}
		return ops, nil
	case ActSecurityBlockSource:
		var p SecurityBlockSourcePayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		var ops []VyosOp
		for _, rule := range p.Rules {
			more, err := firewallRuleOps(rule.Chain, rule.FirewallRule)
			if err != nil {
				return nil, err
			}
			ops = append(ops, more...)
		}
		return ops, nil
	case ActSecurityUnblock:
		var p SecurityUnblockSourcePayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		ops := make([]VyosOp, 0, len(p.Rules))
		for _, rule := range p.Rules {
			ops = append(ops, deleteOp([]string{"firewall", "ipv4", rule.Chain, "filter", "rule", strconv.Itoa(rule.ID)}))
		}
		return ops, nil
	case ActDhcpReservationAdd:
		var p DhcpReservationPayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		reservation := p.Reservation
		base := dhcpReservationBase(reservation)
		return []VyosOp{
			setOp(appendCopy(base, "ip-address"), reservation.IP),
			setOp(appendCopy(base, dialect.dhcpMacLeaf()), reservation.Mac),
		}, nil
	case ActDhcpReservationImport:
		var p DhcpReservationImportPayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		if len(p.Reservations) == 0 {
			return nil, fmt.Errorf("reservation import action has no reservations")
		}
		var ops []VyosOp
		for _, r := range p.Reservations {
			base := dhcpReservationBase(r)
			ops = append(ops,
				setOp(appendCopy(base, "ip-address"), r.IP),
				setOp(appendCopy(base, dialect.dhcpMacLeaf()), r.Mac),
			)
		}
		return ops, nil
	case ActDhcpReservationUpdate:
		var p DhcpReservationUpdatePayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		previousBase := dhcpReservationBase(p.Previous)
		base := dhcpReservationBase(p.Reservation)
		ops := []VyosOp{}
		if !samePath(previousBase, base) {
			ops = append(ops, deleteOp(previousBase))
		}
		ops = append(ops,
			setOp(appendCopy(base, "ip-address"), p.Reservation.IP),
			setOp(appendCopy(base, dialect.dhcpMacLeaf()), p.Reservation.Mac),
		)
		return ops, nil
	case ActDhcpReservationDel:
		var p DhcpReservationPayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		return []VyosOp{deleteOp(dhcpReservationBase(p.Reservation))}, nil
	case ActPPPoeMTUSet:
		var p PPPoeMTUSetPayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		if !validPPPoeName(p.Name) || p.MTU < 576 || p.MTU > 9000 || p.MRU < 576 || p.MRU > 9000 || p.MRU > p.MTU {
			return nil, validationError("PPPoE MTU/MRU 无效。")
		}
		base := []string{"interfaces", "pppoe", p.Name}
		return []VyosOp{setOp(appendCopy(base, "mtu"), strconv.Itoa(p.MTU)), setOp(appendCopy(base, "mru"), strconv.Itoa(p.MRU))}, nil
	case ActPPPoeAuthSet:
		return nil, fmt.Errorf("secret-backed PPPoE auth replacement requires apply-time secret resolution")
	case ActPPPoeSessionDelete:
		var p PPPoeSessionDeletePayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		if !validPPPoeName(p.Name) {
			return nil, validationError("输入参数无效：name。")
		}
		return []VyosOp{deleteOp([]string{"interfaces", "pppoe", p.Name})}, nil
	case ActPPPoeSessionCreate:
		return nil, fmt.Errorf("secret-backed PPPoE create requires apply-time secret resolution")
	case ActPPPoeSessionEdit:
		var p PPPoeSessionEditPayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		return pppoeSessionOps(p.Session, p.Previous)
	case ActWireGuardPeerAdd:
		var p WireGuardPeerPayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		return wireGuardPeerAddOps(p.Interface, p.Peer), nil
	case ActWireGuardPeerEdit:
		var p WireGuardPeerEditPayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		return wireGuardPeerEditOps(p.Interface, p.Peer, p.Previous), nil
	case ActWireGuardPeerDelete:
		var p WireGuardPeerPayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		return []VyosOp{deleteOp(wireGuardPeerBase(p.Interface, p.Peer.Name))}, nil
	case ActDhcpPoolUpsert:
		var p DhcpPoolUpsertPayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		return dhcpPoolUpsertOps(p), nil
	case ActDhcpPoolDelete:
		var p DhcpPoolDeletePayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		return dhcpPoolDeleteOps(p), nil
	case ActDnsHostMappingUpsert:
		var p DnsHostMappingUpsertPayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		return dnsHostMappingUpsertOps(p), nil
	case ActDnsHostMappingDelete:
		var p DnsHostMappingDeletePayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		return dnsHostMappingDeleteOps(p), nil
	case ActPPPoeDistanceSet:
		var p PPPoeDistanceSetPayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		return pppoeDistanceSetOps(p), nil
	case ActWanLoadBalancingUpsert:
		var p WanLBUpsertPayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		return wanLoadBalancingUpsertOps(p), nil
	case ActWanLoadBalancingDelete:
		return wanLoadBalancingDeleteOps(), nil
	case ActFirewallRuleSwap:
		var p FirewallRuleSwapPayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		return firewallRuleSwapOps(p)
	case ActNatPortForwardWizard:
		var p NatPortForwardWizardPayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		return natPortForwardWizardOps(p)
	default:
		return nil, fmt.Errorf("unsupported change type %q", action.Type)
	}
}

// DiffForAction renders the human-readable review diff for an action.
// OperationsForActionWithSecrets is the only execution path for actions whose
// values live in the encrypted Vault. Returned operations contain plaintext and
// must stay in memory for guardd submission only.
func OperationsForActionWithSecrets(action Action, dialect OperationDialect, resolve func(name string) (string, error)) ([]VyosOp, error) {
	if action.Type != ActPPPoeSessionCreate && action.Type != ActPPPoeAuthSet {
		return OperationsForAction(action, dialect)
	}
	var usernameSecret, passwordSecret string
	var build func(string, string) ([]VyosOp, error)
	if action.Type == ActPPPoeSessionCreate {
		var p PPPoeSessionCreatePayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		usernameSecret, passwordSecret = p.UsernameSecret, p.PasswordSecret
		build = func(u, pw string) ([]VyosOp, error) { return pppoeCreateOps(p, u, pw) }
	} else {
		var p PPPoeAuthSetPayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		usernameSecret, passwordSecret = p.UsernameSecret, p.PasswordSecret
		build = func(u, pw string) ([]VyosOp, error) { return pppoeAuthSetOps(p, u, pw) }
	}
	if resolve == nil {
		return nil, NewAppError(503, "VAULT_UNAVAILABLE", "Vault 不可用，无法解析 PPPoE 凭据引用。")
	}
	username, err := resolve(usernameSecret)
	if err != nil || username == "" {
		return nil, NewAppError(409, "SECRET_UNAVAILABLE", "无法解析用户名密钥引用；未提交任何配置。")
	}
	password, err := resolve(passwordSecret)
	if err != nil || password == "" {
		return nil, NewAppError(409, "SECRET_UNAVAILABLE", "无法解析密码密钥引用；未提交任何配置。")
	}
	ops, err := build(username, password)
	// Drop references promptly; Go strings are immutable, but no error/log includes them.
	username, password = "", ""
	if err != nil {
		return nil, NewAppError(400, "VALIDATION_ERROR", "解析后的凭据不符合 VyOS 配置值约束，未提交。")
	}
	return ops, nil
}

func DiffForAction(action Action, dialect OperationDialect) (string, error) {
	var lines []string
	switch action.Type {
	case ActFirewallRuleAdd:
		var p FirewallRuleAddPayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		if reason := FirewallRuleReadOnlyReason(p.Rule.FirewallRule); reason != "" {
			return "", fmt.Errorf("rule #%d is read-only and cannot be rebuilt losslessly: %s", p.Rule.ID, reason)
		}
		lines = append(lines, firewallRuleDiff(p.Rule.Chain, p.Rule.FirewallRule, "+ set")...)
	case ActFirewallRuleEdit:
		var p FirewallRuleEditPayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		if reason := FirewallRuleReadOnlyReason(p.Rule.FirewallRule); reason != "" {
			return "", fmt.Errorf("rule #%d is read-only and cannot be rebuilt losslessly: %s", p.Rule.ID, reason)
		}
		rule := p.Rule
		lines = append(lines, "~ "+firewallActionTitle("修改", rule.Family, fmt.Sprintf("防火墙规则 #%d（%s，原地替换全部匹配条件）", rule.ID, ChainLabels[rule.Chain])))
		lines = append(lines, firewallRuleDiff(rule.Chain, rule.FirewallRule, "~ set")...)
	case ActFirewallDefaultSet:
		var p FirewallDefaultPayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		family := normalizeFirewallFamily(p.Family)
		if family == "" {
			return "", fmt.Errorf("unsupported firewall address family")
		}
		lines = append(lines, "~ "+firewallActionTitle("将", family, fmt.Sprintf("%s链默认动作设为 %s", ChainLabels[p.Chain], quoteValue(p.DefaultAction))))
		lines = append(lines, fmt.Sprintf("~ set firewall %s %s filter default-action %s", family, p.Chain, quoteValue(p.DefaultAction)))
	case ActFirewallAliasAdd:
		var p FirewallAliasPayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		meta := FirewallAliasVyos[p.Alias.Type]
		base := "firewall group " + meta.Group + " " + p.Alias.Name
		if p.Alias.Description != "" {
			lines = append(lines, "+ set "+base+" description "+quoteValue(p.Alias.Description))
		}
		for _, member := range p.Alias.Members {
			lines = append(lines, "+ set "+base+" "+meta.Member+" "+quoteValue(member))
		}
	case ActFirewallAliasUpdate:
		var p FirewallAliasUpdatePayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		meta := FirewallAliasVyos[p.Alias.Type]
		base := "firewall group " + meta.Group + " " + p.Alias.Name
		lines = append(lines, "~ 更新防火墙对象 "+p.Alias.Name+"（"+meta.Label+"）")
		if p.Alias.Description != p.Previous.Description {
			if p.Alias.Description != "" {
				lines = append(lines, "~ set "+base+" description "+quoteValue(p.Alias.Description))
			} else {
				lines = append(lines, "- delete "+base+" description")
			}
		}
		for _, member := range p.Previous.Members {
			if !containsString(p.Alias.Members, member) {
				lines = append(lines, "- delete "+base+" "+meta.Member+" "+quoteValue(member))
			}
		}
		for _, member := range p.Alias.Members {
			if !containsString(p.Previous.Members, member) {
				lines = append(lines, "+ set "+base+" "+meta.Member+" "+quoteValue(member))
			}
		}
	case ActFirewallAliasDelete:
		var p FirewallAliasPayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		meta := FirewallAliasVyos[p.Alias.Type]
		lines = append(lines, "- delete firewall group "+meta.Group+" "+p.Alias.Name)
	case ActFirewallRuleToggle:
		var p FirewallRuleTogglePayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		family := normalizeFirewallFamily(p.Family)
		if family == "" {
			return "", fmt.Errorf("unsupported firewall address family")
		}
		if p.Enabled {
			lines = append(lines, "~ "+firewallActionTitle("启用", family, fmt.Sprintf("防火墙规则 #%d（%s）", p.ID, ChainLabels[p.Chain])))
			lines = append(lines, fmt.Sprintf("- delete firewall %s %s filter rule %d disable", family, p.Chain, p.ID))
		} else {
			lines = append(lines, "~ "+firewallActionTitle("禁用", family, fmt.Sprintf("防火墙规则 #%d（%s）", p.ID, ChainLabels[p.Chain])))
			lines = append(lines, fmt.Sprintf("+ set firewall %s %s filter rule %d disable", family, p.Chain, p.ID))
		}
	case ActFirewallRuleDelete:
		var p FirewallRuleDeletePayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		family := normalizeFirewallFamily(p.Family)
		if family == "" {
			return "", fmt.Errorf("unsupported firewall address family")
		}
		lines = append(lines, fmt.Sprintf("- delete firewall %s %s filter rule %d", family, p.Chain, p.ID))
	case ActNatRuleAdd:
		var p NatRulePayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		rule := p.Rule
		base := "nat destination rule " + strconv.Itoa(rule.ID)
		lines = append(lines,
			"+ set "+base+" description "+quoteValue(rule.Description),
			"+ set "+base+" inbound-interface name "+quoteValue(rule.InboundInterface),
			"+ set "+base+" protocol "+quoteValue(rule.Protocol),
			"+ set "+base+" destination port "+quoteValue(strconv.Itoa(rule.ExternalPort)),
			"+ set "+base+" translation address "+quoteValue(rule.InternalAddress),
			"+ set "+base+" translation port "+quoteValue(strconv.Itoa(rule.InternalPort)),
		)
		if v := strDeref(rule.SourceCidr); v != "" {
			lines = append(lines, "+ set "+base+" source address "+quoteValue(v))
		}
	case ActNatRuleToggle:
		var p NatRuleTogglePayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		if p.Enabled {
			lines = append(lines, fmt.Sprintf("~ 启用端口转发规则 #%d", p.ID))
			lines = append(lines, fmt.Sprintf("- delete nat destination rule %d disable", p.ID))
		} else {
			lines = append(lines, fmt.Sprintf("~ 禁用端口转发规则 #%d", p.ID))
			lines = append(lines, fmt.Sprintf("+ set nat destination rule %d disable", p.ID))
		}
	case ActNatRuleDelete:
		var p NatRuleDeletePayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		lines = append(lines, fmt.Sprintf("- delete nat destination rule %d", p.ID))
	case ActRouteAdd:
		var p RoutePayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		route := p.Route
		base := "protocols static route " + route.Destination
		lines = append(lines, "+ set "+base+" next-hop "+quoteValue(route.NextHop))
		if route.Description != "" {
			lines = append(lines, "+ set "+base+" description "+quoteValue(route.Description))
		}
	case ActRouteToggle:
		var p RouteTogglePayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		if p.Enabled {
			lines = append(lines, "~ 启用静态路由 "+p.Destination)
			lines = append(lines, "- delete protocols static route "+p.Destination+" disable")
		} else {
			lines = append(lines, "~ 禁用静态路由 "+p.Destination)
			lines = append(lines, "+ set protocols static route "+p.Destination+" disable")
		}
	case ActRouteDelete:
		var p RouteDeletePayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		lines = append(lines, "- delete protocols static route "+p.Destination)
	case ActInterfaceAdminSet, ActInterfaceVirtualCreate, ActInterfaceVirtualDelete, ActInterfaceBridgeMemberSet:
		return interfaceWriteDiff(action)
	case ActInterfaceDescSet:
		var p InterfaceDescriptionPayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		if p.Description != "" {
			lines = append(lines, fmt.Sprintf("~ set interfaces %s %s description %s", p.Type, p.Name, quoteValue(p.Description)))
		} else {
			lines = append(lines, fmt.Sprintf("- delete interfaces %s %s description", p.Type, p.Name))
		}
	case ActClientBlock:
		var p ClientBlockPayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		lines = append(lines, firewallRuleDiff(ChainForward, p.Rule.FirewallRule, "+ set")...)
	case ActClientUnblock:
		var p ClientUnblockPayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		refs, err := clientUnblockRefs(p)
		if err != nil {
			return "", err
		}
		for _, ref := range refs {
			lines = append(lines, fmt.Sprintf("- delete firewall %s %s filter rule %d", ref.Family, ref.Chain, ref.ID))
		}
	case ActSecurityBlockSource:
		var p SecurityBlockSourcePayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		for _, rule := range p.Rules {
			lines = append(lines, firewallRuleDiff(rule.Chain, rule.FirewallRule, "+ set")...)
		}
	case ActSecurityUnblock:
		var p SecurityUnblockSourcePayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		for _, rule := range p.Rules {
			lines = append(lines, fmt.Sprintf("- delete firewall ipv4 %s filter rule %d", rule.Chain, rule.ID))
		}
	case ActDhcpReservationAdd:
		var p DhcpReservationPayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		r := p.Reservation
		base := strings.Join(dhcpReservationBase(r), " ")
		lines = append(lines, "+ set "+base+" ip-address "+quoteValue(r.IP))
		lines = append(lines, "+ set "+base+" "+dialect.dhcpMacLeaf()+" "+quoteValue(r.Mac))
	case ActDhcpReservationImport:
		var p DhcpReservationImportPayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		if len(p.Reservations) == 0 {
			return "", fmt.Errorf("reservation import action has no reservations")
		}
		for _, r := range p.Reservations {
			base := strings.Join(dhcpReservationBase(r), " ")
			lines = append(lines,
				"+ set "+base+" ip-address "+quoteValue(r.IP),
				"+ set "+base+" "+dialect.dhcpMacLeaf()+" "+quoteValue(r.Mac),
			)
		}
	case ActDhcpReservationUpdate:
		var p DhcpReservationUpdatePayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		previousBase := dhcpReservationBase(p.Previous)
		base := strings.Join(dhcpReservationBase(p.Reservation), " ")
		if !samePath(previousBase, dhcpReservationBase(p.Reservation)) {
			lines = append(lines, "- delete "+strings.Join(previousBase, " "))
		}
		lines = append(lines, "+ set "+base+" ip-address "+quoteValue(p.Reservation.IP))
		lines = append(lines, "+ set "+base+" "+dialect.dhcpMacLeaf()+" "+quoteValue(p.Reservation.Mac))
	case ActDhcpReservationDel:
		var p DhcpReservationPayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		r := p.Reservation
		lines = append(lines, "- delete "+strings.Join(dhcpReservationBase(r), " "))
	case ActPPPoeMTUSet:
		var p PPPoeMTUSetPayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		if !validPPPoeName(p.Name) || p.MTU < 576 || p.MTU > 9000 || p.MRU < 576 || p.MRU > 9000 || p.MRU > p.MTU {
			return "", fmt.Errorf("invalid PPPoE MTU/MRU action")
		}
		lines = append(lines, fmt.Sprintf("~ 成对设置已禁用 PPPoE 会话 %s 的 MTU/MRU（首次/重新启用时由 pppd 重新协商）", p.Name))
		lines = append(lines, fmt.Sprintf("~ set interfaces pppoe %s mtu %d", p.Name, p.MTU), fmt.Sprintf("~ set interfaces pppoe %s mru %d", p.Name, p.MRU))
	case ActPPPoeAuthSet:
		var p PPPoeAuthSetPayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		if !validPPPoeName(p.Name) || !validSecretName(p.UsernameSecret) || !validSecretName(p.PasswordSecret) || p.UsernameSecret == p.PasswordSecret {
			return "", fmt.Errorf("invalid redacted PPPoE auth action")
		}
		lines = append(lines, fmt.Sprintf("~ 替换已禁用 PPPoE 会话 %s 的认证引用（旧值不读取、不显示；应用时解析）", p.Name))
		lines = append(lines, pppoeAuthSetDiff(p)...)
	case ActPPPoeSessionDelete:
		var p PPPoeSessionDeletePayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		if !validPPPoeName(p.Name) {
			return "", fmt.Errorf("invalid PPPoE delete action")
		}
		lines = append(lines, "- delete interfaces pppoe "+p.Name)
	case ActPPPoeSessionCreate:
		var p PPPoeSessionCreatePayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		if !validPPPoeName(p.Name) || !validSecretName(p.UsernameSecret) || !validSecretName(p.PasswordSecret) || p.UsernameSecret == p.PasswordSecret {
			return "", fmt.Errorf("invalid redacted PPPoE create action")
		}
		lines = append(lines, fmt.Sprintf("~ 新建已禁用 PPPoE 会话 %s（Vault 引用将在应用时解析；不显示明文）", p.Name))
		lines = append(lines, pppoeCreateDiff(p)...)
	case ActPPPoeSessionEdit:
		var p PPPoeSessionEditPayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		if _, err := pppoeSessionOps(p.Session, p.Previous); err != nil {
			return "", err
		}
		lines = append(lines, fmt.Sprintf("~ 修改 PPPoE 会话 %s（仅说明、MTU、启用状态；认证配置不变）", p.Session.Name))
		lines = append(lines, pppoeSessionDiff(p.Session, p.Previous)...)
	case ActWireGuardPeerAdd:
		var p WireGuardPeerPayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		lines = append(lines, wireGuardPeerAddDiff(p.Interface, p.Peer)...)
	case ActWireGuardPeerEdit:
		var p WireGuardPeerEditPayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		peer, previous := p.Peer, p.Previous
		base := "interfaces wireguard " + p.Interface + " peer " + peer.Name
		previousEndpoint := strDeref(previous.Endpoint)
		nextEndpoint := strDeref(peer.Endpoint)
		previousKeepalive := keepaliveValue(previous.PersistentKeepalive)
		nextKeepalive := keepaliveValue(peer.PersistentKeepalive)
		lines = append(lines, fmt.Sprintf("~ 修改 WireGuard 对等端 %s（接口 %s）", peer.Name, p.Interface))
		if previousEndpoint != "" && previousEndpoint != nextEndpoint {
			leaf, _, _ := wireGuardEndpointParts(previousEndpoint)
			lines = append(lines, "- delete "+base+" "+leaf, "- delete "+base+" port")
		}
		if previousKeepalive != nil && (nextKeepalive == nil || *previousKeepalive != *nextKeepalive) {
			lines = append(lines, "- delete "+base+" persistent-keepalive")
		}
		for _, cidr := range previous.AllowedIPs {
			if !containsString(peer.AllowedIPs, cidr) {
				lines = append(lines, "- delete "+base+" allowed-ips "+quoteValue(cidr))
			}
		}
		if previous.PublicKey != peer.PublicKey {
			lines = append(lines, "~ set "+base+" public-key "+quoteValue(peer.PublicKey))
		}
		if previous.Description != peer.Description {
			if peer.Description != "" {
				lines = append(lines, "~ set "+base+" description "+quoteValue(peer.Description))
			} else {
				lines = append(lines, "- delete "+base+" description")
			}
		}
		for _, cidr := range peer.AllowedIPs {
			if !containsString(previous.AllowedIPs, cidr) {
				lines = append(lines, "+ set "+base+" allowed-ips "+quoteValue(cidr))
			}
		}
		if previousEndpoint != nextEndpoint && nextEndpoint != "" {
			leaf, host, port := wireGuardEndpointParts(nextEndpoint)
			lines = append(lines, "~ set "+base+" "+leaf+" "+quoteValue(host), "~ set "+base+" port "+quoteValue(port))
		}
		if previousKeepalive != nil && nextKeepalive != nil && *previousKeepalive != *nextKeepalive {
			lines = append(lines, "~ set "+base+" persistent-keepalive "+quoteValue(strconv.Itoa(*nextKeepalive)))
		} else if previousKeepalive == nil && nextKeepalive != nil {
			lines = append(lines, "~ set "+base+" persistent-keepalive "+quoteValue(strconv.Itoa(*nextKeepalive)))
		}
	case ActWireGuardPeerDelete:
		var p WireGuardPeerPayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		lines = append(lines, "- delete interfaces wireguard "+p.Interface+" peer "+p.Peer.Name)
	case ActDhcpPoolUpsert, ActDhcpPoolDelete, ActDnsHostMappingUpsert, ActDnsHostMappingDelete, ActFirewallRuleSwap, ActNatPortForwardWizard, ActPPPoeDistanceSet, ActWanLoadBalancingUpsert, ActWanLoadBalancingDelete:
		ops, err := OperationsForAction(action, dialect)
		if err != nil {
			return "", err
		}
		lines = append(lines, phase4DiffLines(ops)...)
	default:
		return "", fmt.Errorf("unsupported change type %q", action.Type)
	}
	return strings.Join(lines, "\n"), nil
}

func containsString(list []string, needle string) bool {
	for _, item := range list {
		if item == needle {
			return true
		}
	}
	return false
}

func allDigits(s string) bool {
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
