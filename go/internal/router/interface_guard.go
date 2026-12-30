package router

import (
	"net/netip"
	"net/url"
	"os"
	"strings"

	"vantage/internal/changes"
)

func splitGuardList(values ...string) []string {
	out := []string{}
	for _, value := range values {
		for _, field := range strings.FieldsFunc(value, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
		}) {
			field = strings.TrimSpace(field)
			if field != "" {
				out = append(out, field)
			}
		}
	}
	return out
}

func appendGuardUnique(list []string, value string) ([]string, bool) {
	for _, item := range list {
		if item == value {
			return list, false
		}
	}
	return append(list, value), true
}

func guardAddressHost(raw string) string {
	value := strings.TrimSpace(raw)
	if slash := strings.IndexByte(value, '/'); slash > 0 {
		value = value[:slash]
	}
	if value == "" {
		return ""
	}
	addr, err := netip.ParseAddr(value)
	if err != nil || addr.Zone() != "" {
		return ""
	}
	return addr.String()
}

func mergedInterfaceAddressHosts(iface InterfaceInfo) []string {
	hosts := []string{}
	add := func(raw string) {
		if host := guardAddressHost(raw); host != "" {
			hosts, _ = appendGuardUnique(hosts, host)
		}
	}
	for _, raw := range iface.ConfiguredAddresses {
		add(raw)
	}
	for _, raw := range iface.Addresses {
		add(raw)
	}
	for _, address := range iface.RuntimeAddresses {
		add(address.Local)
		add(address.CIDR)
	}
	return hosts
}

func liveManagementIPs(apiURL string) []string {
	out := []string{}
	add := func(raw string) {
		host := guardAddressHost(raw)
		if host == "" {
			return
		}
		out, _ = appendGuardUnique(out, host)
	}
	// A loopback VyOS API URL is local transport, not proof that only lo is a
	// management path. Ignore loopback here so the browser-facing bind address
	// (or the conservative fallback) identifies the real management interface.
	if parsed, err := url.Parse(apiURL); err == nil {
		if host := guardAddressHost(parsed.Hostname()); host != "" {
			if addr, parseErr := netip.ParseAddr(host); parseErr != nil || !addr.IsLoopback() {
				add(host)
			}
		}
	}
	add(os.Getenv("HOST"))
	add(os.Getenv("DASHBOARD_HOST"))
	for _, value := range splitGuardList(os.Getenv("VANTAGE_MANAGEMENT_IPS"), os.Getenv("VANTAGE_GUARD_MANAGEMENT_IPS")) {
		add(value)
	}
	return out
}

// liveInterfaceGuard derives management and bridge-membership safety facts from
// the running config, the merged runtime view and explicit deployment overrides.
// Management is identified by the API endpoint address and, defensively, by
// VANTAGE_MANAGEMENT_INTERFACES / VANTAGE_GUARD_* variables when the API process
// happens to receive them.
func liveInterfaceGuard(config configMap, merged []InterfaceInfo, apiURL string) changes.InterfaceGuard {
	guard := changes.InterfaceGuard{
		ManagementIPs: liveManagementIPs(apiURL),
		Members:       map[string][]string{},
		MemberBlocked: map[string]string{},
	}
	setBlocked := func(name, reason string) {
		if name != "" && guard.MemberBlocked[name] == "" {
			guard.MemberBlocked[name] = reason
		}
	}
	for _, name := range splitGuardList(os.Getenv("VANTAGE_MANAGEMENT_INTERFACES"), os.Getenv("VANTAGE_GUARD_INTERFACE")) {
		guard.ManagementInterfaces, _ = appendGuardUnique(guard.ManagementInterfaces, name)
	}

	interfaces := asObj(config["interfaces"])
	for _, typ := range sortedKeys(interfaces) {
		nodes := asObj(interfaces[typ])
		for _, name := range sortedKeys(nodes) {
			node := asObj(nodes[name])
			if typ == "bridge" || typ == "bonding" {
				members := asStringList(asObj(node["member"])["interface"])
				if len(members) > 0 {
					guard.Members[name] = append([]string(nil), members...)
					for _, member := range members {
						setBlocked(member, "该接口已是网桥或聚合接口 "+name+" 的成员。")
					}
				}
			}
			if src := asString(node["source-interface"]); src != nil && *src != "" {
				guard.UsedAsSource, _ = appendGuardUnique(guard.UsedAsSource, *src)
			}
			if len(asObj(node["vif"])) > 0 {
				setBlocked(name, "该接口配置了 VLAN 子接口，不能直接作为网桥成员。")
			}
			if has(node, "vrf") {
				setBlocked(name, "该接口配置了 VRF，不能直接作为网桥成员。")
			}
		}
	}

	for _, iface := range merged {
		matched := false
		for _, host := range mergedInterfaceAddressHosts(iface) {
			for _, mgmt := range guard.ManagementIPs {
				if host == mgmt {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if matched {
			guard.ManagementInterfaces, _ = appendGuardUnique(guard.ManagementInterfaces, iface.Name)
		}
	}
	// A member of a management bridge/bond is part of the management path too.
	for changed := true; changed; {
		changed = false
		for _, name := range append([]string(nil), guard.ManagementInterfaces...) {
			for _, member := range guard.Members[name] {
				var added bool
				guard.ManagementInterfaces, added = appendGuardUnique(guard.ManagementInterfaces, member)
				changed = changed || added
			}
		}
	}
	guard.ManagementKnown = len(guard.ManagementInterfaces) > 0

	if !guard.ManagementKnown {
		conservative := []string{}
		for _, iface := range merged {
			if !iface.Configured {
				continue
			}
			if iface.Name == "eth0" || len(iface.ConfiguredAddresses) > 0 || len(iface.Addresses) > 0 {
				conservative, _ = appendGuardUnique(conservative, iface.Name)
			}
		}
		for changed := true; changed; {
			changed = false
			for _, name := range append([]string(nil), conservative...) {
				for _, member := range guard.Members[name] {
					var added bool
					conservative, added = appendGuardUnique(conservative, member)
					changed = changed || added
				}
			}
		}
		guard.ConservativeProtected = conservative
	}
	return guard
}

func demoInterfaceGuard(state *DemoState) changes.InterfaceGuard {
	guard := changes.InterfaceGuard{
		ManagementInterfaces: []string{"eth0"},
		ManagementKnown:      true,
		Members:              map[string][]string{},
	}
	if state != nil {
		for name, members := range state.InterfaceMembers {
			guard.Members[name] = append([]string{}, members...)
		}
	}
	return guard
}

// decorateInterfaceConfig adds guarded write capabilities and bridge members
// to the read-only interface view. Reasons are only emitted when an action is
// unavailable; the server re-validates every staged request independently.
func decorateInterfaceConfig(infos []InterfaceInfo, guard changes.InterfaceGuard) []InterfaceInfo {
	for i := range infos {
		info := &infos[i]
		admin, adminReason := changes.InterfaceAdminEligibility(info.InterfaceInfo, info.Configured, guard)
		del, deleteReason := changes.InterfaceDeleteEligibility(info.InterfaceInfo, info.Configured, guard)
		member, memberReason := changes.InterfaceBridgeMemberEligibility(info.InterfaceInfo, info.Configured, guard)
		management, _ := changes.InterfaceManagementProtected(info.InterfaceInfo, guard)
		info.Config = InterfaceConfigInfo{
			Management: management, Admin: admin, AdminReason: adminReason,
			Delete: del, DeleteReason: deleteReason,
			BridgeMember: member, BridgeMemberReason: memberReason,
		}
		if info.Type == "bridge" {
			members := guard.Members[info.Name]
			info.Members = append([]string{}, members...)
		}
	}
	return infos
}
