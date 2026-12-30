package changes

import (
	"regexp"
	"strconv"
	"strings"
)

const IPv6GroupUnsupportedReason = "规则使用了对象组或接口组，IPv6 编辑暂不支持这些引用。"

var (
	writableFirewallProtocols = map[string]bool{
		"tcp": true, "udp": true, "tcp_udp": true, "icmp": true,
	}
	writableIPv6FirewallProtocols = map[string]bool{
		"tcp": true, "udp": true, "tcp_udp": true, "ipv6-icmp": true,
	}
	validConnectionStates = map[string]bool{
		"new": true, "established": true, "related": true, "invalid": true, "untracked": true,
	}
	interfaceNamePattern  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,63}$`)
	limitRatePattern      = regexp.MustCompile(`^[1-9][0-9]{0,6}/(second|minute|hour|day)$`)
	icmpNumberPattern     = regexp.MustCompile(`^[0-9]{1,3}$`)
	icmpTypeNamePattern   = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
	firewallLimitBurstMax = 1000000
)

// IsWritableFirewallProtocol reports whether the write path can express the
// VyOS protocol value losslessly.
func IsWritableFirewallProtocol(value string) bool { return writableFirewallProtocols[value] }

func IsWritableIPv6FirewallProtocol(value string) bool {
	return writableIPv6FirewallProtocols[value]
}

func firewallFamilyTitle(family string) string {
	if normalizeFirewallFamily(family) == FirewallFamilyIPv6 {
		return "IPv6 "
	}
	return ""
}

func firewallActionTitle(verb, family, noun string) string {
	if normalizeFirewallFamily(family) == FirewallFamilyIPv6 {
		return verb + " IPv6 " + noun
	}
	return verb + noun
}

func normalizeFirewallFamily(family string) string {
	switch strings.ToLower(strings.TrimSpace(family)) {
	case "", FirewallFamilyIPv4:
		return FirewallFamilyIPv4
	case FirewallFamilyIPv6:
		return FirewallFamilyIPv6
	default:
		return ""
	}
}

func firewallIPv6UsesGroups(rule FirewallRule) bool {
	return rule.SourceGroup != nil || rule.DestinationGroup != nil || rule.SourcePortGroup != nil || rule.DestinationPortGroup != nil || strDeref(rule.InboundInterfaceGroup) != ""
}

// IsValidFirewallConnectionState reports whether value is a VyOS connection-state.
func IsValidFirewallConnectionState(value string) bool { return validConnectionStates[value] }

// IsValidFirewallInterfaceName validates a draft inbound-interface name.
func IsValidFirewallInterfaceName(value string) bool { return interfaceNamePattern.MatchString(value) }

// IsValidFirewallInterfaceGroup validates a draft inbound-interface group name.
func IsValidFirewallInterfaceGroup(value string) bool { return aliasNamePattern.MatchString(value) }

// IsValidFirewallLimitRate validates a VyOS limit rate such as 10/second.
func IsValidFirewallLimitRate(value string) bool { return limitRatePattern.MatchString(value) }

// IsValidFirewallIcmpNumber validates an ICMP type/code number (0-255).
func IsValidFirewallIcmpNumber(value string) bool {
	if !icmpNumberPattern.MatchString(value) {
		return false
	}
	n, err := strconv.Atoi(value)
	return err == nil && n >= 0 && n <= 255
}

// IsValidFirewallIcmpTypeName validates an ICMP type-name such as echo-request.
func IsValidFirewallIcmpTypeName(value string) bool { return icmpTypeNamePattern.MatchString(value) }

// IsValidFirewallLimitBurst validates a VyOS limit burst value (1..1000000).
func IsValidFirewallLimitBurst(value int) bool {
	return value >= 1 && value <= firewallLimitBurstMax
}

func firewallLimitBurstValid(value int) bool { return IsValidFirewallLimitBurst(value) }

// ReadOnlyReasonForUnsupported renders the human explanation for rules that
// carry attributes the write path cannot rebuild.
func ReadOnlyReasonForUnsupported(codes []string) string {
	if len(codes) == 0 {
		return "规则包含当前控制台无法无损重建的配置，已锁定为只读，请在 VyOS 中直接维护。"
	}
	return "规则包含当前控制台无法无损重建的配置（" + strings.Join(codes, "、") + "），已锁定为只读，请在 VyOS 中直接维护。"
}

// FirewallRuleReadOnlyReason returns a non-empty explanation when the rule must
// not be edited, toggled or deleted through this console. It is defensive: even
// if a caller hand-builds a rule object (or an older record lacks the ReadOnly
// flag), values outside the writable model are still refused.
func FirewallRuleReadOnlyReason(rule FirewallRule) string {
	family := normalizeFirewallFamily(rule.Family)
	if family == "" {
		return "规则地址族（" + rule.Family + "）不受支持，已锁定为只读。"
	}
	if family == FirewallFamilyIPv6 && firewallIPv6UsesGroups(rule) {
		return IPv6GroupUnsupportedReason
	}
	if rule.ReadOnly {
		if rule.ReadOnlyReason != nil && strings.TrimSpace(*rule.ReadOnlyReason) != "" {
			return *rule.ReadOnlyReason
		}
		return ReadOnlyReasonForUnsupported(rule.Unsupported)
	}
	if len(rule.Unsupported) > 0 {
		return ReadOnlyReasonForUnsupported(rule.Unsupported)
	}
	if rule.Action != "accept" && rule.Action != "drop" && rule.Action != "reject" {
		return "规则的 action（" + rule.Action + "）无法由本控制台无损重建，已锁定为只读。"
	}
	if rule.Protocol != nil {
		allowed := IsWritableFirewallProtocol(*rule.Protocol)
		if family == FirewallFamilyIPv6 {
			allowed = IsWritableIPv6FirewallProtocol(*rule.Protocol)
		}
		if !allowed {
			return "规则的 protocol（" + *rule.Protocol + "）无法由本控制台无损重建，已锁定为只读。"
		}
	}
	hasName := strDeref(rule.InboundInterface) != ""
	hasGroup := strDeref(rule.InboundInterfaceGroup) != ""
	if hasName && hasGroup {
		return "规则同时设置了 inbound-interface name 与 group，无法无损重建，已锁定为只读。"
	}
	if rule.LimitBurst != nil {
		if rule.LimitRate == nil || !IsValidFirewallLimitRate(strDeref(rule.LimitRate)) {
			return "规则的 limit 条件缺少可用的 rate 或 burst 超出范围，无法无损重建，已锁定为只读。"
		}
		if !firewallLimitBurstValid(*rule.LimitBurst) {
			return "规则的 limit burst 超出范围，无法无损重建，已锁定为只读。"
		}
	}
	if rule.LimitRate != nil && !IsValidFirewallLimitRate(*rule.LimitRate) {
		return "规则的 limit rate（" + *rule.LimitRate + "）格式不受支持，已锁定为只读。"
	}
	for _, state := range rule.ConnectionState {
		if !IsValidFirewallConnectionState(state) {
			return "规则的 connection-state（" + state + "）不受支持，已锁定为只读。"
		}
	}
	hasIcmp := strDeref(rule.IcmpType) != "" || strDeref(rule.IcmpCode) != "" || strDeref(rule.IcmpTypeName) != ""
	if hasIcmp {
		expectedProtocol := "icmp"
		if family == FirewallFamilyIPv6 {
			expectedProtocol = "ipv6-icmp"
		}
		if rule.Protocol == nil || *rule.Protocol != expectedProtocol {
			return "规则带有 ICMP 条件但 protocol 不匹配，无法无损重建，已锁定为只读。"
		}
		if v := strDeref(rule.IcmpType); v != "" && !IsValidFirewallIcmpNumber(v) {
			return "规则的 icmp type（" + v + "）不受支持，已锁定为只读。"
		}
		if v := strDeref(rule.IcmpCode); v != "" && !IsValidFirewallIcmpNumber(v) {
			return "规则的 icmp code（" + v + "）不受支持，已锁定为只读。"
		}
		if v := strDeref(rule.IcmpCode); v != "" && strDeref(rule.IcmpType) == "" && strDeref(rule.IcmpTypeName) == "" {
			return "规则只设置了 icmp code 而没有 type，无法无损重建，已锁定为只读。"
		}
		if v := strDeref(rule.IcmpTypeName); v != "" && !IsValidFirewallIcmpTypeName(v) {
			return "规则的 icmp type-name（" + v + "）不受支持，已锁定为只读。"
		}
	}
	return ""
}

// assertWritableRule is the defensive gate used by edit/toggle/delete.
func assertWritableRule(rule *FirewallRule, action, family string) error {
	reason := FirewallRuleReadOnlyReason(*rule)
	if reason == "" && normalizeFirewallFamily(rule.Family) != normalizeFirewallFamily(family) {
		reason = "规则地址族与当前变更不一致，已锁定为只读。"
	}
	if reason == "" {
		return nil
	}
	return Errorf(409, ErrorReadOnlyRule, "规则 #%d 受只读保护，无法%s：%s", rule.ID, action, reason)
}
