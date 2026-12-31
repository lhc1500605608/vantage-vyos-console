package changes

import (
	"net/netip"
	"strconv"
	"strings"
)

func findClientByID(ctx *PrepareContext, id string) *ClientDevice {
	for i := range ctx.Clients {
		if ctx.Clients[i].ID == id {
			return &ctx.Clients[i]
		}
	}
	return nil
}

func parseClientBlockTarget(raw string) (netip.Addr, error) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return netip.Addr{}, validationError("该终端没有可用于拉黑的 IP 地址。")
	}
	if strings.Contains(text, "/") {
		return netip.Addr{}, validationError("终端 IP 地址必须是单个地址，不能是网段。")
	}
	addr, err := netip.ParseAddr(text)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, validationError("终端 IP 地址无效，无法拉黑。")
	}
	addr = addr.Unmap()
	switch {
	case addr.IsUnspecified():
		return netip.Addr{}, validationError("不能拉黑未指定地址。")
	case addr.IsLoopback():
		return netip.Addr{}, validationError("不能拉黑回环地址。")
	case addr.IsMulticast():
		return netip.Addr{}, validationError("不能拉黑组播地址。")
	}
	if addr.Is4() {
		first := addr.As4()[0]
		if first == 0 {
			return netip.Addr{}, validationError("不能拉黑未指定或保留地址。")
		}
		if first >= 224 {
			return netip.Addr{}, validationError("不能拉黑组播或广播地址。")
		}
	}
	return addr, nil
}

func addressFromConfigValue(raw string) (netip.Addr, bool) {
	host := interfaceAddressHost(raw)
	if host == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func isKnownNetworkOrBroadcast(raw string, target netip.Addr) bool {
	if !target.Is4() {
		return false
	}
	value := strings.TrimSpace(raw)
	slash := strings.IndexByte(value, '/')
	if slash <= 0 {
		return false
	}
	bits, err := strconv.Atoi(value[slash+1:])
	if err != nil || bits < 0 || bits > 30 {
		return false
	}
	host := interfaceAddressHost(value)
	parsed, ok := parseIpv4Cidr(host + "/" + strconv.Itoa(bits))
	if !ok {
		return false
	}
	return target == netip.MustParseAddr(intToIpv4(parsed.network)) || target == netip.MustParseAddr(intToIpv4(parsed.broadcast))
}

func protectedClientTargetError(addr netip.Addr) error {
	return Errorf(409, "PROTECTED_TARGET", "%s 是路由器或管理地址，不能拉黑。", addr)
}

func validateClientBlockTarget(ctx *PrepareContext, addr netip.Addr) error {
	for _, iface := range ctx.Interfaces {
		for _, raw := range iface.Addresses {
			if host, ok := addressFromConfigValue(raw); ok && host == addr {
				return protectedClientTargetError(addr)
			}
			if isKnownNetworkOrBroadcast(raw, addr) {
				return validationError("%s 是已知网段的网络地址或广播地址，不能拉黑。", addr)
			}
		}
	}
	for _, raw := range ctx.InterfaceGuard.ManagementIPs {
		if host, ok := addressFromConfigValue(raw); ok && host == addr {
			return protectedClientTargetError(addr)
		}
	}
	for _, pool := range ctx.DHCP.Pools {
		if host, ok := addressFromConfigValue(pool.Gateway); ok && host == addr {
			return protectedClientTargetError(addr)
		}
		if !addr.Is4() {
			continue
		}
		parsed, ok := parseIpv4Cidr(pool.Subnet)
		if !ok || parsed.prefix > 30 {
			continue
		}
		if addr == netip.MustParseAddr(intToIpv4(parsed.network)) || addr == netip.MustParseAddr(intToIpv4(parsed.broadcast)) {
			return validationError("%s 是 DHCP 网段的网络地址或广播地址，不能拉黑。", addr)
		}
	}
	return nil
}

func isManagedClientRule(rule FirewallRule, clientID string) bool {
	return strDeref(rule.ManagedBy) == "client" && strDeref(rule.ClientID) == clientID
}

func clientManagedRules(firewall FirewallSet, clientID string) (refs []ClientRuleRef, firstEnabled ClientRuleRef, hasEnabled bool) {
	refs = []ClientRuleRef{}
	for _, chain := range ChainNames {
		state := firewall[chain]
		if state == nil {
			continue
		}
		scan := func(family string, rules []FirewallRule) {
			for _, rule := range rules {
				if !isManagedClientRule(rule, clientID) {
					continue
				}
				ref := ClientRuleRef{Chain: chain, ID: rule.ID, Family: family}
				refs = append(refs, ref)
				if rule.Enabled && !hasEnabled {
					hasEnabled = true
					firstEnabled = ref
				}
			}
		}
		scan(FirewallFamilyIPv4, state.Rules)
		if state.IPv6 != nil {
			scan(FirewallFamilyIPv6, state.IPv6.Rules)
		}
	}
	return refs, firstEnabled, hasEnabled
}
