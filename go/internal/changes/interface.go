package changes

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// InterfaceGuard carries configuration-derived safety facts for interface
// writes. It is populated by the live router from the running config and
// runtime observations; demo mode only pins eth0 as the management interface.
type InterfaceGuard struct {
	// ManagementIPs are addresses owned by the management plane (API endpoint
	// and optional deployment overrides). Any interface holding one is protected.
	ManagementIPs []string
	// ManagementInterfaces are names positively identified as management
	// interfaces, including members of a management bridge or bond.
	ManagementInterfaces []string
	// ManagementKnown is true once at least one management interface was
	// positively identified. When false, writes fail closed for eth0 and for
	// interfaces carrying configured or runtime addresses.
	ManagementKnown bool
	// ConservativeProtected lists names protected only because management
	// identity could not be established.
	ConservativeProtected []string
	// Members maps a configured bridge or bond interface to its member interfaces.
	Members map[string][]string
	// UsedAsSource lists interfaces used as source-interface by another interface.
	UsedAsSource []string
	// MemberBlocked records config-derived reasons an interface cannot join a bridge.
	MemberBlocked map[string]string
}

var (
	dummyInterfacePattern     = regexp.MustCompile(`^dum(?:0|[1-9][0-9]{0,3})$`)
	bridgeInterfacePattern    = regexp.MustCompile(`^br(?:0|[1-9][0-9]{0,3})$`)
	interfaceWriteNamePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,23}$`)
)

// interfaceAdminType matches the guard allowlist naming: Ethernet may use any
// path-safe interface name, while dummy/bridge writes are limited to dumN/brN.
func interfaceAdminType(typ, name string) bool {
	switch typ {
	case "ethernet":
		return validExistingInterfaceName(name)
	case "dummy":
		return validDummyInterfaceName(name)
	case "bridge":
		return validBridgeInterfaceName(name)
	}
	return false
}

func validDummyInterfaceName(name string) bool  { return dummyInterfacePattern.MatchString(name) }
func validBridgeInterfaceName(name string) bool { return bridgeInterfacePattern.MatchString(name) }
func validExistingInterfaceName(name string) bool {
	return interfaceWriteNamePattern.MatchString(name)
}

// interfaceAddressHost extracts the host IP from "addr/prefix" or plain text.
// Non-address strings such as "dhcp" return "".
func interfaceAddressHost(raw string) string {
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

func interfaceMatchesManagementIP(iface InterfaceInfo, guard InterfaceGuard) bool {
	for _, raw := range iface.Addresses {
		host := interfaceAddressHost(raw)
		if host == "" {
			continue
		}
		for _, mgmt := range guard.ManagementIPs {
			if m := interfaceAddressHost(mgmt); m != "" && m == host {
				return true
			}
		}
	}
	return false
}

// InterfaceManagementProtected reports whether an interface is positively
// identified as management or as a member of a management bridge/bond.
func InterfaceManagementProtected(iface InterfaceInfo, guard InterfaceGuard) (bool, string) {
	for _, name := range guard.ManagementInterfaces {
		if name == iface.Name {
			return true, fmt.Sprintf("接口 %s 是管理接口或管理网桥/聚合的成员，禁止禁用、删除或变更桥接关系。", iface.Name)
		}
	}
	if interfaceMatchesManagementIP(iface, guard) {
		return true, fmt.Sprintf("接口 %s 承载管理地址，禁止禁用、删除或变更桥接关系。", iface.Name)
	}
	return false, ""
}

func interfaceConservativelyProtected(iface InterfaceInfo, guard InterfaceGuard) (bool, string) {
	if guard.ManagementKnown {
		return false, ""
	}
	for _, name := range guard.ConservativeProtected {
		if name == iface.Name {
			return true, "无法确认管理接口，该接口按保守策略受保护。"
		}
	}
	if iface.Name == "eth0" {
		return true, "无法确认管理接口，保守保护 eth0。"
	}
	if len(iface.Addresses) > 0 {
		return true, "无法确认管理接口，保守保护承载地址的接口。"
	}
	return false, ""
}

// InterfaceAdminEligibility reports whether the current admin state can be
// toggled. Enabling a disabled interface is always allowed for the supported
// types; disabling is blocked for management or unresolved interfaces.
func InterfaceAdminEligibility(iface InterfaceInfo, configured bool, guard InterfaceGuard) (bool, string) {
	if !configured {
		return false, "仅运行态接口，不在 VyOS 配置中，不能写入。"
	}
	if !interfaceAdminType(iface.Type, iface.Name) {
		return false, "当前仅支持启停以太网、dummy（dumN）与网桥（brN）接口。"
	}
	if !iface.AdminUp {
		return true, ""
	}
	if blocked, reason := InterfaceManagementProtected(iface, guard); blocked {
		return false, reason
	}
	if blocked, reason := interfaceConservativelyProtected(iface, guard); blocked {
		return false, reason
	}
	return true, ""
}

// InterfaceDeleteEligibility reports whether a virtual interface can be deleted.
func InterfaceDeleteEligibility(iface InterfaceInfo, configured bool, guard InterfaceGuard) (bool, string) {
	if !configured {
		return false, "仅运行态接口，不在 VyOS 配置中，不能删除。"
	}
	if iface.Type == "dummy" {
		if !validDummyInterfaceName(iface.Name) {
			return false, "仅支持删除命名为 dumN 的 dummy 接口。"
		}
	} else if iface.Type == "bridge" {
		if !validBridgeInterfaceName(iface.Name) {
			return false, "仅支持删除命名为 brN 的网桥接口。"
		}
	} else {
		return false, "仅 dummy 与网桥接口可删除；物理接口及其他类型接口不能删除。"
	}
	if blocked, reason := InterfaceManagementProtected(iface, guard); blocked {
		return false, reason
	}
	if blocked, reason := interfaceConservativelyProtected(iface, guard); blocked {
		return false, reason
	}
	return true, ""
}

// InterfaceBridgeMemberEligibility reports whether an interface may be added
// as a bridge member. Only disabled, address-less Ethernet interfaces qualify:
// VyOS forbids bridge members with addresses or existing bridge/bond/source
// roles, and dummy interfaces are not valid bridge member types.
func InterfaceBridgeMemberEligibility(iface InterfaceInfo, configured bool, guard InterfaceGuard) (bool, string) {
	if !configured {
		return false, "仅运行态接口，不在 VyOS 配置中，不能加入网桥。"
	}
	if iface.Type != "ethernet" || !validExistingInterfaceName(iface.Name) {
		return false, "仅已禁用的空闲以太网接口可加入网桥；dummy 等其他类型不能作为网桥成员。"
	}
	if blocked, reason := InterfaceManagementProtected(iface, guard); blocked {
		return false, reason
	}
	if blocked, reason := interfaceConservativelyProtected(iface, guard); blocked {
		return false, reason
	}
	if reason := guard.MemberBlocked[iface.Name]; reason != "" {
		return false, reason
	}
	for _, name := range guard.UsedAsSource {
		if name == iface.Name {
			return false, "该接口正作为其他接口的源接口（如 PPPoE），不能加入网桥。"
		}
	}
	for parent, members := range guard.Members {
		for _, member := range members {
			if member == iface.Name {
				return false, "该接口已是网桥或聚合接口 " + parent + " 的成员。"
			}
		}
	}
	if iface.AdminUp {
		return false, "请先禁用该以太网接口，再将其加入网桥。"
	}
	if len(iface.Addresses) > 0 {
		return false, "该接口仍配置了地址或 DHCP，需先移除地址后才能加入网桥。"
	}
	return true, ""
}

// normalizeInterfaceIPv4Address accepts a canonical IPv4 interface address
// with an explicit prefix (1..32). Network/broadcast addresses for ordinary
// prefixes, loopback, multicast and reserved first octets are rejected.
func normalizeInterfaceIPv4Address(raw string) (string, bool) {
	value := strings.TrimSpace(raw)
	if value == "" || strings.Contains(value, "%") || strings.Count(value, "/") != 1 {
		return "", false
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil || !prefix.Addr().Is4() || prefix.Addr().Is4In6() {
		return "", false
	}
	bits := prefix.Bits()
	if bits < 1 || bits > 32 {
		return "", false
	}
	addr := prefix.Addr()
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() {
		return "", false
	}
	n, ok := ipv4ToInt(addr.String())
	if !ok {
		return "", false
	}
	first := n >> 24
	if first == 0 || first == 127 || first >= 224 {
		return "", false
	}
	if bits <= 30 {
		parsed, ok := parseIpv4Cidr(addr.String() + "/" + strconv.Itoa(bits))
		if !ok || n == parsed.network || n == parsed.broadcast {
			return "", false
		}
	}
	return addr.String() + "/" + strconv.Itoa(bits), true
}

func validateInterfaceDescription(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if runeLen(value) > 80 {
		return "", validationError("接口描述不能超过 80 个字符")
	}
	if hasControl(value) {
		return "", validationError("描述不能包含控制字符")
	}
	return value, nil
}

// interfaceEnableConflict refuses enabling an interface whose configured or
// observed address is already active on another enabled interface. This is the
// common leftover-management-interface case (for example an old eth0 still
// carrying the address that was migrated to br0).
func interfaceEnableConflict(ctx *PrepareContext, iface InterfaceInfo) error {
	for _, raw := range iface.Addresses {
		host := interfaceAddressHost(raw)
		if host == "" {
			continue
		}
		for _, other := range ctx.Interfaces {
			if other.Name == iface.Name || !other.AdminUp {
				continue
			}
			for _, otherRaw := range other.Addresses {
				if interfaceAddressHost(otherRaw) == host {
					return Errorf(409, "ADDRESS_CONFLICT", "启用接口 %s 会与已启用的接口 %s 使用相同地址 %s，可能造成地址冲突。", iface.Name, other.Name, host)
				}
			}
		}
	}
	return nil
}

func interfaceProtectionError(iface InterfaceInfo, guard InterfaceGuard) error {
	if blocked, reason := InterfaceManagementProtected(iface, guard); blocked {
		return Errorf(409, "MANAGEMENT_INTERFACE", "%s", reason)
	}
	if blocked, reason := interfaceConservativelyProtected(iface, guard); blocked {
		return Errorf(409, "INTERFACE_PROTECTED", "%s", reason)
	}
	return nil
}

// bridgeMemberProtectionError refuses deleting a bridge when one of its
// configured members is part of the management path, even if the bridge itself
// does not hold a management address.
func bridgeMemberProtectionError(ctx *PrepareContext, bridgeName string) error {
	guard := ctx.InterfaceGuard
	for _, memberName := range guard.Members[bridgeName] {
		if member := findInterfaceByName(ctx, memberName); member != nil {
			if err := interfaceProtectionError(*member, guard); err != nil {
				return err
			}
			continue
		}
		for _, name := range guard.ManagementInterfaces {
			if name == memberName {
				return Errorf(409, "MANAGEMENT_INTERFACE", "网桥 %s 的成员 %s 是管理接口，不能删除该网桥。", bridgeName, memberName)
			}
		}
		for _, name := range guard.ConservativeProtected {
			if name == memberName {
				return Errorf(409, "INTERFACE_PROTECTED", "无法确认管理接口，网桥 %s 的成员 %s 受保守保护，不能删除该网桥。", bridgeName, memberName)
			}
		}
	}
	return nil
}

func findInterfaceByName(ctx *PrepareContext, name string) *InterfaceInfo {
	for i := range ctx.Interfaces {
		if ctx.Interfaces[i].Name == name {
			return &ctx.Interfaces[i]
		}
	}
	return nil
}

func findInterfaceTyped(ctx *PrepareContext, typ, name string) *InterfaceInfo {
	for i := range ctx.Interfaces {
		if ctx.Interfaces[i].Type == typ && ctx.Interfaces[i].Name == name {
			return &ctx.Interfaces[i]
		}
	}
	return nil
}

type interfaceAdminDraft struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

type interfaceVirtualCreateDraft struct {
	Type        string   `json:"type"`
	Name        string   `json:"name"`
	Address     *string  `json:"address,omitempty"`
	Description *string  `json:"description,omitempty"`
	Members     []string `json:"members,omitempty"`
	Enabled     *bool    `json:"enabled,omitempty"`
}

type interfaceVirtualDeleteDraft struct {
	Type string `json:"type"`
	Name string `json:"name"`
}

type interfaceBridgeMemberDraft struct {
	Bridge   string `json:"bridge"`
	Member   string `json:"member"`
	Attached bool   `json:"attached"`
}

func prepareInterfaceChange(ctx *PrepareContext, typ string, payload json.RawMessage, now int64) (*PreparedChange, error) {
	_ = now
	switch typ {
	case ActInterfaceAdminSet:
		if err := requireKeys(payload, "name", "enabled"); err != nil {
			return nil, err
		}
		d, err := decodeStrict[interfaceAdminDraft](payload)
		if err != nil {
			return nil, err
		}
		d.Name = strings.TrimSpace(d.Name)
		if !validExistingInterfaceName(d.Name) {
			return nil, validationError("输入参数无效：name。")
		}
		iface := findInterfaceByName(ctx, d.Name)
		if iface == nil {
			return nil, Errorf(404, "NOT_FOUND", "未找到接口 %s。", d.Name)
		}
		if !interfaceAdminType(iface.Type, iface.Name) {
			return nil, validationError("当前仅支持启停以太网、dummy（dumN）与网桥（brN）接口。")
		}
		if iface.AdminUp == d.Enabled {
			state := "禁用"
			if d.Enabled {
				state = "启用"
			}
			return nil, Errorf(409, "NO_CHANGE", "接口 %s 已处于%s状态。", iface.Name, state)
		}
		if !d.Enabled {
			if err := interfaceProtectionError(*iface, ctx.InterfaceGuard); err != nil {
				return nil, err
			}
		} else if err := interfaceEnableConflict(ctx, *iface); err != nil {
			return nil, err
		}
		action := NewAction(ActInterfaceAdminSet, InterfaceAdminSetPayload{Name: iface.Name, Type: iface.Type, Enabled: d.Enabled})
		if d.Enabled {
			return finish(action, "启用接口 "+iface.Name,
				"应用时重新执行接口配置脚本，链路可能短暂抖动；未确认时 guard 自动回滚", "medium")
		}
		return finish(action, "禁用接口 "+iface.Name,
			"将中断该接口承载的流量；未确认时 guard 自动回滚", "high")

	case ActInterfaceVirtualCreate:
		if err := requireKeys(payload, "type", "name"); err != nil {
			return nil, err
		}
		d, err := decodeStrict[interfaceVirtualCreateDraft](payload)
		if err != nil {
			return nil, err
		}
		typ := strings.TrimSpace(d.Type)
		name := strings.TrimSpace(d.Name)
		switch typ {
		case "dummy":
			if !validDummyInterfaceName(name) {
				return nil, validationError("dummy 接口名须为 dum 加 1–4 位数字，例如 dum0。")
			}
		case "bridge":
			if !validBridgeInterfaceName(name) {
				return nil, validationError("网桥名须为 br 加 1–4 位数字，例如 br0。")
			}
		default:
			return nil, validationError("仅支持创建 dummy 或网桥接口。")
		}
		for _, existing := range ctx.Interfaces {
			if existing.Name == name {
				return nil, Errorf(409, "INTERFACE_EXISTS", "接口 %s 已存在。", name)
			}
		}
		description := ""
		if d.Description != nil {
			trimmed, err := validateInterfaceDescription(*d.Description)
			if err != nil {
				return nil, err
			}
			description = trimmed
		}
		address := ""
		if d.Address != nil {
			raw := strings.TrimSpace(*d.Address)
			if raw != "" {
				normalized, ok := normalizeInterfaceIPv4Address(raw)
				if !ok {
					return nil, validationError("IPv4 地址须为有效 CIDR（如 10.10.20.1/24），不能使用网络地址、广播地址或保留地址。")
				}
				address = normalized
			}
		}
		if address != "" {
			host := interfaceAddressHost(address)
			for _, mgmt := range ctx.InterfaceGuard.ManagementIPs {
				if interfaceAddressHost(mgmt) == host {
					return nil, Errorf(409, "ADDRESS_CONFLICT", "地址 %s 已被管理接口占用。", host)
				}
			}
			for _, existing := range ctx.Interfaces {
				for _, raw := range existing.Addresses {
					if interfaceAddressHost(raw) == host {
						return nil, Errorf(409, "ADDRESS_CONFLICT", "地址 %s 已被接口 %s 使用。", host, existing.Name)
					}
				}
			}
		}
		enabled := true
		if d.Enabled != nil {
			enabled = *d.Enabled
		}
		members := make([]string, 0, len(d.Members))
		if address == "" && description == "" && len(d.Members) == 0 {
			return nil, validationError("请至少填写 IPv4 地址或描述（网桥也可指定空闲成员接口）。")
		}
		if len(d.Members) > 0 {
			if typ != "bridge" {
				return nil, validationError("只有网桥可以指定成员接口。")
			}
			if len(d.Members) > 16 {
				return nil, validationError("单个网桥最多添加 16 个成员接口。")
			}
			seen := make(map[string]bool, len(d.Members))
			for _, raw := range d.Members {
				memberName := strings.TrimSpace(raw)
				if !validExistingInterfaceName(memberName) {
					return nil, validationError("成员接口名称无效：%s。", raw)
				}
				if seen[memberName] {
					return nil, validationError("成员接口 %s 重复。", memberName)
				}
				seen[memberName] = true
				member := findInterfaceByName(ctx, memberName)
				if member == nil {
					return nil, validationError("成员接口 %s 不存在。", memberName)
				}
				if err := interfaceProtectionError(*member, ctx.InterfaceGuard); err != nil {
					return nil, err
				}
				if ok, reason := InterfaceBridgeMemberEligibility(*member, true, ctx.InterfaceGuard); !ok {
					return nil, Errorf(409, "INTERFACE_NOT_ELIGIBLE", "%s", reason)
				}
				members = append(members, memberName)
			}
		}
		action := NewAction(ActInterfaceVirtualCreate, InterfaceVirtualCreatePayload{
			Type: typ, Name: name, Address: address, Description: description,
			Members: members, Enabled: &enabled,
		})
		title := "新建 dummy 接口 " + name
		if typ == "bridge" {
			title = "新建网桥 " + name
		}
		summary := "新建虚拟接口"
		if address != "" {
			summary += " · " + address
		}
		if len(members) > 0 {
			summary += fmt.Sprintf(" · 成员 %d 个", len(members))
		}
		if !enabled {
			summary += " · 创建后禁用"
		}
		risk := "medium"
		if len(members) > 0 {
			risk = "high"
			summary += "；绑定成员会重新应用网桥与成员接口脚本，相关链路可能中断"
		}
		return finish(action, title, summary, risk)

	case ActInterfaceVirtualDelete:
		if err := requireKeys(payload, "type", "name"); err != nil {
			return nil, err
		}
		d, err := decodeStrict[interfaceVirtualDeleteDraft](payload)
		if err != nil {
			return nil, err
		}
		typ := strings.TrimSpace(d.Type)
		name := strings.TrimSpace(d.Name)
		if typ != "dummy" && typ != "bridge" {
			return nil, validationError("仅 dummy 与网桥接口可删除。")
		}
		if typ == "dummy" && !validDummyInterfaceName(name) {
			return nil, validationError("dummy 接口名须为 dum 加数字。")
		}
		if typ == "bridge" && !validBridgeInterfaceName(name) {
			return nil, validationError("网桥名须为 br 加数字。")
		}
		iface := findInterfaceTyped(ctx, typ, name)
		if iface == nil {
			return nil, Errorf(404, "NOT_FOUND", "未找到接口 %s。", name)
		}
		if err := interfaceProtectionError(*iface, ctx.InterfaceGuard); err != nil {
			return nil, err
		}
		for _, used := range ctx.InterfaceGuard.UsedAsSource {
			if used == name {
				return nil, Errorf(409, "INTERFACE_IN_USE", "接口 %s 正作为其他接口的源接口（如 PPPoE），不能删除。", name)
			}
		}
		if typ == "bridge" {
			if err := bridgeMemberProtectionError(ctx, name); err != nil {
				return nil, err
			}
		}
		action := NewAction(ActInterfaceVirtualDelete, InterfaceVirtualDeletePayload{Type: typ, Name: name})
		title := "删除 dummy 接口 " + name
		if typ == "bridge" {
			title = "删除网桥 " + name
		}
		summary := "删除虚拟接口会移除其全部配置与地址"
		if typ == "bridge" {
			if count := len(ctx.InterfaceGuard.Members[name]); count > 0 {
				summary += fmt.Sprintf("，并解除 %d 个成员绑定", count)
			} else {
				summary += "及其网桥配置"
			}
		}
		summary += "；未确认时 guard 自动回滚"
		return finish(action, title, summary, "high")

	case ActInterfaceBridgeMemberSet:
		if err := requireKeys(payload, "bridge", "member", "attached"); err != nil {
			return nil, err
		}
		d, err := decodeStrict[interfaceBridgeMemberDraft](payload)
		if err != nil {
			return nil, err
		}
		bridgeName := strings.TrimSpace(d.Bridge)
		memberName := strings.TrimSpace(d.Member)
		if !validBridgeInterfaceName(bridgeName) {
			return nil, validationError("网桥名须为 br 加 1–4 位数字，例如 br0。")
		}
		if !validExistingInterfaceName(memberName) {
			return nil, validationError("成员接口名称无效。")
		}
		bridge := findInterfaceByName(ctx, bridgeName)
		if bridge == nil {
			return nil, Errorf(404, "NOT_FOUND", "未找到网桥 %s。", bridgeName)
		}
		if bridge.Type != "bridge" {
			return nil, validationError("接口 %s 不是网桥。", bridgeName)
		}
		member := findInterfaceByName(ctx, memberName)
		if member == nil {
			return nil, Errorf(404, "NOT_FOUND", "未找到接口 %s。", memberName)
		}
		attached := false
		for _, existing := range ctx.InterfaceGuard.Members[bridgeName] {
			if existing == memberName {
				attached = true
				break
			}
		}
		if d.Attached == attached {
			if d.Attached {
				return nil, Errorf(409, "NO_CHANGE", "接口 %s 已在网桥 %s 中。", memberName, bridgeName)
			}
			return nil, Errorf(409, "NO_CHANGE", "接口 %s 不在网桥 %s 中。", memberName, bridgeName)
		}
		if member.Type != "ethernet" {
			return nil, validationError("仅以太网接口可作为网桥成员。")
		}
		if err := interfaceProtectionError(*bridge, ctx.InterfaceGuard); err != nil {
			return nil, err
		}
		if d.Attached {
			if err := interfaceProtectionError(*member, ctx.InterfaceGuard); err != nil {
				return nil, err
			}
			if ok, reason := InterfaceBridgeMemberEligibility(*member, true, ctx.InterfaceGuard); !ok {
				return nil, Errorf(409, "INTERFACE_NOT_ELIGIBLE", "%s", reason)
			}
		} else if err := interfaceProtectionError(*member, ctx.InterfaceGuard); err != nil {
			return nil, err
		}
		action := NewAction(ActInterfaceBridgeMemberSet, InterfaceBridgeMemberSetPayload{Bridge: bridgeName, Member: memberName, Attached: d.Attached})
		if d.Attached {
			return finish(action, fmt.Sprintf("将接口 %s 加入网桥 %s", memberName, bridgeName),
				"绑定成员会重新应用网桥与成员接口脚本，相关链路可能短暂中断；未确认时 guard 自动回滚", "high")
		}
		return finish(action, fmt.Sprintf("从网桥 %s 移除接口 %s", bridgeName, memberName),
			"解绑成员会重新应用网桥与成员接口脚本，相关链路可能短暂中断；未确认时 guard 自动回滚", "high")
	}
	return nil, fmt.Errorf("unsupported interface change type %q", typ)
}

func interfaceWriteOps(action Action) ([]VyosOp, error) {
	switch action.Type {
	case ActInterfaceAdminSet:
		var p InterfaceAdminSetPayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		if !interfaceAdminType(p.Type, p.Name) {
			return nil, validationError("接口启停参数无效。")
		}
		path := []string{"interfaces", p.Type, p.Name, "disable"}
		if p.Enabled {
			return []VyosOp{deleteOp(path)}, nil
		}
		return []VyosOp{setOp(path)}, nil
	case ActInterfaceVirtualCreate:
		var p InterfaceVirtualCreatePayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		base := []string{"interfaces", p.Type, p.Name}
		var ops []VyosOp
		if p.Address != "" {
			ops = append(ops, setOp(appendCopy(base, "address"), p.Address))
		}
		if p.Description != "" {
			ops = append(ops, setOp(appendCopy(base, "description"), p.Description))
		}
		if p.Enabled != nil && !*p.Enabled {
			ops = append(ops, setOp(appendCopy(base, "disable")))
		}
		for _, member := range p.Members {
			ops = append(ops, setOp(appendCopy(base, "member", "interface"), member))
		}
		if len(ops) == 0 {
			return nil, validationError("虚拟接口没有可写入的配置。")
		}
		return ops, nil
	case ActInterfaceVirtualDelete:
		var p InterfaceVirtualDeletePayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		return []VyosOp{deleteOp([]string{"interfaces", p.Type, p.Name})}, nil
	case ActInterfaceBridgeMemberSet:
		var p InterfaceBridgeMemberSetPayload
		if err := action.Decode(&p); err != nil {
			return nil, err
		}
		base := []string{"interfaces", "bridge", p.Bridge, "member", "interface"}
		if p.Attached {
			return []VyosOp{setOp(base, p.Member)}, nil
		}
		return []VyosOp{deleteOp(appendCopy(base, p.Member))}, nil
	}
	return nil, fmt.Errorf("unsupported interface change type %q", action.Type)
}

func interfaceWriteDiff(action Action) (string, error) {
	var lines []string
	switch action.Type {
	case ActInterfaceAdminSet:
		var p InterfaceAdminSetPayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		base := "interfaces " + p.Type + " " + p.Name
		if p.Enabled {
			lines = append(lines, "~ 启用接口 "+p.Name+"（重新应用接口脚本，链路可能短暂抖动）")
			lines = append(lines, "- delete "+base+" disable")
		} else {
			lines = append(lines, "~ 禁用接口 "+p.Name+"（将中断该接口流量；未确认时 guard 自动回滚）")
			lines = append(lines, "+ set "+base+" disable")
		}
	case ActInterfaceVirtualCreate:
		var p InterfaceVirtualCreatePayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		base := "interfaces " + p.Type + " " + p.Name
		label := "新建 dummy 接口 " + p.Name
		if p.Type == "bridge" {
			label = "新建网桥 " + p.Name
		}
		lines = append(lines, "~ "+label)
		if p.Address != "" {
			lines = append(lines, "+ set "+base+" address "+quoteValue(p.Address))
		}
		if p.Description != "" {
			lines = append(lines, "+ set "+base+" description "+quoteValue(p.Description))
		}
		if p.Enabled != nil && !*p.Enabled {
			lines = append(lines, "+ set "+base+" disable")
		}
		for _, member := range p.Members {
			lines = append(lines, "+ set "+base+" member interface "+quoteValue(member))
		}
	case ActInterfaceVirtualDelete:
		var p InterfaceVirtualDeletePayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		lines = append(lines, "- delete interfaces "+p.Type+" "+p.Name)
	case ActInterfaceBridgeMemberSet:
		var p InterfaceBridgeMemberSetPayload
		if err := action.Decode(&p); err != nil {
			return "", err
		}
		base := "interfaces bridge " + p.Bridge + " member interface"
		if p.Attached {
			lines = append(lines, "+ set "+base+" "+quoteValue(p.Member))
		} else {
			lines = append(lines, "- delete "+base+" "+p.Member)
		}
	default:
		return "", fmt.Errorf("unsupported interface change type %q", action.Type)
	}
	return strings.Join(lines, "\n"), nil
}
