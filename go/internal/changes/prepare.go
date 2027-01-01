package changes

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// PrepareContext carries the current router state used to validate and build a change.
type PrepareContext struct {
	Mode            string
	Interfaces      []InterfaceInfo
	InterfaceGuard  InterfaceGuard
	Firewall        FirewallSet
	FirewallAliases []FirewallAlias
	NatRules        []NatRule
	SourceNatRules  []SourceNatRule
	Routes          []StaticRoute
	Clients         []ClientDevice
	DHCP            PrepareDHCP
	WireGuard       *WireGuardData
	PPPoeSessions   []PPPoeSessionSettings
	HasSecret       func(name string) (bool, error)
	Reserved        *ReservedIDs
}

type PrepareDHCP struct {
	Pools        []DhcpPool
	Leases       []DhcpLease
	Reservations []DhcpReservation
	HostMappings []StaticHostMapping
}

// ReservedIDs are identifiers present in the running config that the UI cannot
// represent but that new objects must never overwrite.
type ReservedIDs struct {
	FirewallRules     map[string][]int
	NatRuleIDs        []int
	RouteDestinations []string
}

type strictDraft interface {
	validate() error
}

func decodeStrict[T any](raw json.RawMessage) (T, error) {
	var out T
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return out, validationError("输入参数无效。")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return out, validationError("输入参数无效。")
	}
	return out, nil
}

func requireKeys(raw json.RawMessage, keys ...string) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return validationError("输入参数无效。")
	}
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			return validationError("输入参数无效：缺少字段 %s。", k)
		}
	}
	return nil
}

func hasControl(s string) bool {
	for _, r := range s {
		if r <= 0x1f || r == 0x7f {
			return true
		}
	}
	return false
}

func runeLen(s string) int { return utf8.RuneCountInString(s) }

func truncateRunes(s string, max int) string {
	if runeLen(s) <= max {
		return s
	}
	return string([]rune(s)[:max])
}

// flexPort accepts a JSON string or number and keeps its textual form.
type flexPort struct {
	Value string
}

func (p *flexPort) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return fmt.Errorf("port must be a string or number")
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		p.Value = strings.TrimSpace(s)
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var n json.Number
	if err := dec.Decode(&n); err != nil {
		return fmt.Errorf("port must be a string or number")
	}
	p.Value = strings.TrimSpace(n.String())
	return nil
}

func validateDescription(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", validationError("请输入规则名称")
	}
	if runeLen(value) > 60 {
		return "", validationError("名称不能超过 60 个字符")
	}
	if hasControl(value) {
		return "", validationError("名称不能包含控制字符")
	}
	if reservedDescPrefix.MatchString(value) {
		return "", validationError("名称不能以 [VP:sec:、[VP:client:、[VP:schedule: 或 [VP:dnat: 开头（保留给系统托管规则）")
	}
	return value, nil
}

func validateAliasName(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", validationError("请输入对象名称")
	}
	if runeLen(value) > 40 {
		return "", validationError("对象名称不能超过 40 个字符")
	}
	if !aliasNamePattern.MatchString(value) {
		return "", validationError("对象名称须以字母开头，仅可包含字母、数字、下划线、连字符和点")
	}
	return value, nil
}

type firewallDraft struct {
	Chain                 string            `json:"chain"`
	Family                string            `json:"family,omitempty"`
	Description           string            `json:"description"`
	Action                string            `json:"action"`
	Protocol              string            `json:"protocol"`
	Source                *string           `json:"source"`
	Destination           *string           `json:"destination"`
	DestinationPort       flexPort          `json:"destinationPort"`
	SourcePort            flexPort          `json:"sourcePort"`
	SourceGroup           *FirewallAliasRef `json:"sourceGroup"`
	DestinationGroup      *FirewallAliasRef `json:"destinationGroup"`
	SourcePortGroup       *FirewallAliasRef `json:"sourcePortGroup"`
	DestinationPortGroup  *FirewallAliasRef `json:"destinationPortGroup"`
	InboundInterface      *string           `json:"inboundInterface"`
	InboundInterfaceGroup *string           `json:"inboundInterfaceGroup"`
	ConnectionState       []string          `json:"connectionState"`
	LimitRate             *string           `json:"limitRate"`
	LimitBurst            *int              `json:"limitBurst"`
	IcmpType              *string           `json:"icmpType"`
	IcmpCode              *string           `json:"icmpCode"`
	IcmpTypeName          *string           `json:"icmpTypeName"`
	Log                   *bool             `json:"log"`
	ID                    int               `json:"id"`
}

// normalizeOptionalTrimmed trims an optional draft string and maps empty text
// back to nil so "clear this condition" and "field omitted" are equivalent.
func normalizeOptionalTrimmed(value *string) *string {
	if value == nil {
		return nil
	}
	trimmed := strings.TrimSpace(*value)
	if trimmed == "" {
		return nil
	}
	return &trimmed
}

func validChain(chain string) bool {
	return chain == ChainForward || chain == ChainInput || chain == ChainOutput
}

func validateFirewallDraft(d *firewallDraft) error {
	if !validChain(d.Chain) {
		return validationError("输入参数无效：chain。")
	}
	d.Family = normalizeFirewallFamily(d.Family)
	if d.Family == "" {
		return validationError("输入参数无效：family。")
	}
	desc, err := validateDescription(d.Description)
	if err != nil {
		return err
	}
	d.Description = desc
	if d.Action != "accept" && d.Action != "drop" && d.Action != "reject" {
		return validationError("输入参数无效：action。")
	}
	switch d.Protocol {
	case "any", "tcp", "udp", "tcp_udp":
	case "icmp":
		if d.Family == FirewallFamilyIPv6 {
			return validationError("IPv6 规则的 ICMP 协议请选择 ipv6-icmp。")
		}
	case "ipv6-icmp":
		if d.Family != FirewallFamilyIPv6 {
			return validationError("ipv6-icmp 仅适用于 IPv6 规则。")
		}
	default:
		return validationError("输入参数无效：protocol。")
	}
	if d.Family == FirewallFamilyIPv6 {
		for _, item := range []struct {
			set   bool
			label string
		}{
			{d.SourceGroup != nil || d.DestinationGroup != nil, "来源或目的对象"},
			{d.SourcePortGroup != nil || d.DestinationPortGroup != nil, "端口对象"},
			{d.InboundInterfaceGroup != nil, "接口组"},
		} {
			if item.set {
				return validationError("IPv6 规则暂不支持%s。", item.label)
			}
		}
	}
	d.InboundInterface = normalizeOptionalTrimmed(d.InboundInterface)
	if d.InboundInterface != nil && !IsValidFirewallInterfaceName(*d.InboundInterface) {
		return validationError("输入参数无效：inboundInterface。")
	}
	d.InboundInterfaceGroup = normalizeOptionalTrimmed(d.InboundInterfaceGroup)
	if d.InboundInterfaceGroup != nil && !IsValidFirewallInterfaceGroup(*d.InboundInterfaceGroup) {
		return validationError("输入参数无效：inboundInterfaceGroup。")
	}
	if d.InboundInterface != nil && d.InboundInterfaceGroup != nil {
		return validationError("入站接口与入站接口组只能填写一项。")
	}
	states := make([]string, 0, len(d.ConnectionState))
	for _, raw := range d.ConnectionState {
		value := strings.ToLower(strings.TrimSpace(raw))
		if !IsValidFirewallConnectionState(value) {
			return validationError("输入参数无效：connectionState。")
		}
		if !containsString(states, value) {
			states = append(states, value)
		}
	}
	d.ConnectionState = states
	d.LimitRate = normalizeOptionalTrimmed(d.LimitRate)
	if d.LimitRate != nil && !IsValidFirewallLimitRate(*d.LimitRate) {
		return validationError("输入参数无效：limitRate（示例：10/second）。")
	}
	if d.LimitBurst != nil {
		if !IsValidFirewallLimitBurst(*d.LimitBurst) {
			return validationError("输入参数无效：limitBurst（1–1000000）。")
		}
		if d.LimitRate == nil {
			return validationError("设置 limitBurst 时必须同时填写 limitRate。")
		}
	}
	d.IcmpType = normalizeOptionalTrimmed(d.IcmpType)
	d.IcmpCode = normalizeOptionalTrimmed(d.IcmpCode)
	d.IcmpTypeName = normalizeOptionalTrimmed(d.IcmpTypeName)
	hasIcmp := d.IcmpType != nil || d.IcmpCode != nil || d.IcmpTypeName != nil
	if hasIcmp {
		expectedProtocol := "icmp"
		if d.Family == FirewallFamilyIPv6 {
			expectedProtocol = "ipv6-icmp"
		}
		if d.Protocol != expectedProtocol {
			return validationError("只有 ICMP 规则可以指定 ICMP 类型或代码。")
		}
		if d.IcmpType != nil && !IsValidFirewallIcmpNumber(*d.IcmpType) {
			return validationError("输入参数无效：icmpType（0–255）。")
		}
		if d.IcmpCode != nil && !IsValidFirewallIcmpNumber(*d.IcmpCode) {
			return validationError("输入参数无效：icmpCode（0–255）。")
		}
		if d.IcmpCode != nil && d.IcmpType == nil && d.IcmpTypeName == nil {
			return validationError("设置 icmpCode 时必须同时填写 icmpType 或 icmpTypeName。")
		}
		if d.IcmpTypeName != nil && !IsValidFirewallIcmpTypeName(*d.IcmpTypeName) {
			return validationError("输入参数无效：icmpTypeName（小写字母、数字、连字符）。")
		}
	}
	for _, dir := range []struct {
		value *string
		label string
	}{{d.Source, "来源地址"}, {d.Destination, "目的地址"}} {
		if dir.value != nil {
			trimmed := strings.TrimSpace(*dir.value)
			if runeLen(trimmed) > 64 {
				return validationError("输入参数无效：%s过长。", dir.label)
			}
			dir.value = &trimmed
		}
	}
	if d.Log == nil {
		return validationError("输入参数无效：缺少字段 log。")
	}
	for _, ref := range []*FirewallAliasRef{d.SourceGroup, d.DestinationGroup, d.SourcePortGroup, d.DestinationPortGroup} {
		if ref != nil {
			if _, err := validateAliasName(ref.Name); err != nil {
				return err
			}
			ref.Name = strings.TrimSpace(ref.Name)
		}
	}
	return nil
}

type aliasDraft struct {
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	Description *string  `json:"description"`
	Members     []string `json:"members"`
}

func validateAliasDraft(d *aliasDraft) error {
	name, err := validateAliasName(d.Name)
	if err != nil {
		return err
	}
	d.Name = name
	switch d.Type {
	case AliasTypeAddress, AliasTypeNetwork, AliasTypePort, AliasTypeMac:
	default:
		return validationError("输入参数无效：type。")
	}
	if d.Description != nil {
		trimmed := strings.TrimSpace(*d.Description)
		if runeLen(trimmed) > 80 {
			return validationError("对象描述不能超过 80 个字符")
		}
		if hasControl(trimmed) {
			return validationError("描述不能包含控制字符")
		}
		d.Description = &trimmed
	}
	if len(d.Members) == 0 {
		return validationError("至少需要一个成员")
	}
	if len(d.Members) > 128 {
		return validationError("单个对象最多 128 个成员")
	}
	for i, member := range d.Members {
		trimmed := strings.TrimSpace(member)
		if trimmed == "" || runeLen(trimmed) > 80 {
			return validationError("对象成员无效。")
		}
		d.Members[i] = trimmed
	}
	return nil
}

type natDraft struct {
	Description      string  `json:"description"`
	Protocol         string  `json:"protocol"`
	InboundInterface string  `json:"inboundInterface"`
	ExternalPort     int     `json:"externalPort"`
	InternalAddress  string  `json:"internalAddress"`
	InternalPort     int     `json:"internalPort"`
	SourceCidr       *string `json:"sourceCidr"`
}

type routeDraft struct {
	Destination string  `json:"destination"`
	NextHop     string  `json:"nextHop"`
	Description *string `json:"description"`
}

type wireGuardPeerDraft struct {
	Interface           string   `json:"interface"`
	Name                string   `json:"name"`
	Description         *string  `json:"description"`
	PublicKey           string   `json:"publicKey"`
	AllowedIPs          []string `json:"allowedIps"`
	Endpoint            *string  `json:"endpoint"`
	PersistentKeepalive *int     `json:"persistentKeepalive"`
}

type normalizedWireGuardPeer struct {
	Description         string
	PublicKey           string
	AllowedIPs          []string
	Endpoint            *string
	PersistentKeepalive *int
}

func validateWireGuardDraft(d *wireGuardPeerDraft) error {
	d.Interface = strings.TrimSpace(d.Interface)
	if d.Interface == "" {
		return validationError("请选择 WireGuard 接口")
	}
	if runeLen(d.Interface) > 64 {
		return validationError("接口名称不能超过 64 个字符")
	}
	if !wgIfacePattern.MatchString(d.Interface) {
		return validationError("接口名称格式无效")
	}
	d.Name = strings.TrimSpace(d.Name)
	if d.Name == "" {
		return validationError("请输入对等端名称")
	}
	if runeLen(d.Name) > 32 {
		return validationError("对等端名称不能超过 32 个字符")
	}
	if !peerNamePattern.MatchString(d.Name) {
		return validationError("对等端名称须以字母开头，仅可包含字母、数字、下划线和连字符")
	}
	if d.Description != nil {
		trimmed := strings.TrimSpace(*d.Description)
		if runeLen(trimmed) > 80 {
			return validationError("对等端描述不能超过 80 个字符")
		}
		if hasControl(trimmed) {
			return validationError("描述不能包含控制字符")
		}
		d.Description = &trimmed
	}
	d.PublicKey = strings.TrimSpace(d.PublicKey)
	if runeLen(d.PublicKey) > 64 {
		return validationError("公钥长度无效")
	}
	if !ValidateWireGuardKey(d.PublicKey) {
		return validationError("公钥必须是标准 WireGuard base64 编码的 32 字节密钥。")
	}
	if len(d.AllowedIPs) == 0 {
		return validationError("至少需要一个允许网段")
	}
	if len(d.AllowedIPs) > 32 {
		return validationError("最多允许 32 个允许网段")
	}
	for i, raw := range d.AllowedIPs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return validationError("允许网段不能为空")
		}
		if runeLen(trimmed) > 64 {
			return validationError("单个允许网段不能超过 64 个字符")
		}
		d.AllowedIPs[i] = trimmed
	}
	if d.Endpoint != nil {
		trimmed := strings.TrimSpace(*d.Endpoint)
		if runeLen(trimmed) > 300 {
			return validationError("端点长度不能超过 300 个字符")
		}
		d.Endpoint = &trimmed
	}
	if d.PersistentKeepalive != nil {
		v := *d.PersistentKeepalive
		if v < 0 || v > 65535 {
			return validationError("持久保活间隔范围为 0–65535 秒")
		}
	}
	return nil
}

func canonicalWireGuardIpv6(address string) string {
	if ipFamily(address) != 6 || strings.Contains(address, "%") {
		return ""
	}
	addr, err := netip.ParseAddr(address)
	if err != nil {
		return ""
	}
	return strings.ToLower(addr.String())
}

func normalizeWireGuardCidr(raw string) (string, bool) {
	value := strings.TrimSpace(raw)
	if value == "" || strings.Contains(value, "%") {
		return "", false
	}
	slash := strings.Index(value, "/")
	if slash <= 0 || strings.Contains(value[slash+1:], "/") {
		return "", false
	}
	address := value[:slash]
	prefixText := value[slash+1:]
	if len(prefixText) < 1 || len(prefixText) > 3 || !allDigits(prefixText) {
		return "", false
	}
	family := ipFamily(address)
	if family == 0 {
		return "", false
	}
	prefix, _ := strconv.Atoi(prefixText)
	if family == 4 {
		if prefix > 32 {
			return "", false
		}
		return address + "/" + strconv.Itoa(prefix), true
	}
	if prefix > 128 {
		return "", false
	}
	canonical := canonicalWireGuardIpv6(address)
	if canonical == "" {
		return "", false
	}
	return canonical + "/" + strconv.Itoa(prefix), true
}

func normalizeWireGuardEndpoint(raw string) (string, bool) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", false
	}
	var host, portText string
	if strings.HasPrefix(value, "[") {
		closing := strings.Index(value, "]")
		if closing <= 1 || closing+1 >= len(value) || value[closing+1] != ':' {
			return "", false
		}
		literal := value[1:closing]
		if ipFamily(literal) != 6 {
			return "", false
		}
		canonical := canonicalWireGuardIpv6(literal)
		if canonical == "" {
			return "", false
		}
		host = "[" + canonical + "]"
		portText = value[closing+2:]
	} else {
		separator := strings.LastIndex(value, ":")
		if separator <= 0 {
			return "", false
		}
		rawHost := value[:separator]
		portText = value[separator+1:]
		if strings.ContainsAny(rawHost, ":[]") {
			return "", false
		}
		candidate := strings.TrimSuffix(rawHost, ".")
		switch ipFamily(candidate) {
		case 4:
			host = candidate
		case 6:
			return "", false
		default:
			if candidate == "" || len(candidate) > 253 {
				return "", false
			}
			for _, label := range strings.Split(candidate, ".") {
				if !hostnameLabel.MatchString(label) {
					return "", false
				}
			}
			host = strings.ToLower(candidate)
		}
	}
	if len(portText) < 1 || len(portText) > 5 || !allDigits(portText) {
		return "", false
	}
	port, _ := strconv.Atoi(portText)
	if port < 1 || port > 65535 {
		return "", false
	}
	return host + ":" + strconv.Itoa(port), true
}

func normalizeWireGuardPeerDraft(d *wireGuardPeerDraft) (*normalizedWireGuardPeer, error) {
	allowed := make([]string, 0, len(d.AllowedIPs))
	for _, raw := range d.AllowedIPs {
		cidr, ok := normalizeWireGuardCidr(raw)
		if !ok {
			return nil, validationError("允许网段“%s”无效，请输入 IPv4 或 IPv6 CIDR（如 10.88.0.2/32 或 fd00::2/128）。", raw)
		}
		if containsString(allowed, cidr) {
			return nil, validationError("允许网段 %s 重复，请去除重复项。", cidr)
		}
		allowed = append(allowed, cidr)
	}
	var endpoint *string
	if d.Endpoint != nil && *d.Endpoint != "" {
		normalized, ok := normalizeWireGuardEndpoint(*d.Endpoint)
		if !ok {
			return nil, validationError("端点格式无效，应为 IPv4:端口、主机名:端口或 [IPv6]:端口（端口范围 1–65535）。")
		}
		endpoint = &normalized
	}
	var keepalive *int
	if d.PersistentKeepalive != nil && *d.PersistentKeepalive > 0 {
		v := *d.PersistentKeepalive
		keepalive = &v
	}
	description := ""
	if d.Description != nil {
		description = *d.Description
	}
	return &normalizedWireGuardPeer{
		Description:         description,
		PublicKey:           d.PublicKey,
		AllowedIPs:          allowed,
		Endpoint:            endpoint,
		PersistentKeepalive: keepalive,
	}, nil
}

func requireWireGuardInterface(ctx *PrepareContext, name string) (*WireGuardInterface, error) {
	if ctx.WireGuard != nil {
		for i := range ctx.WireGuard.Interfaces {
			if ctx.WireGuard.Interfaces[i].Name == name {
				return &ctx.WireGuard.Interfaces[i], nil
			}
		}
	}
	return nil, Errorf(404, "NOT_FOUND", "未找到 WireGuard 接口 %s。", name)
}

func sameAllowedIPs(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for _, cidr := range a {
		if !containsString(b, cidr) {
			return false
		}
	}
	return true
}

// parsePort validates a VyOS port-multi value: one port, start-end range, or a
// comma-separated list of up to 16 items.
func parsePort(value, label string) (string, error) {
	if value == "" {
		return "", nil
	}
	parts := strings.Split(value, ",")
	if len(parts) > 16 {
		return "", validationError("%s最多包含 16 个端口或范围。", label)
	}
	normalized := make([]string, 0, len(parts))
	portRange := regexp.MustCompile(`^(\d{1,5})(?:-(\d{1,5}))?$`)
	for _, rawPart := range parts {
		part := strings.TrimSpace(rawPart)
		m := portRange.FindStringSubmatch(part)
		if m == nil {
			return "", validationError("%s必须是 1–65535 的端口、start-end 范围或逗号分隔列表。", label)
		}
		start, _ := strconv.Atoi(m[1])
		end := start
		if m[2] != "" {
			end, _ = strconv.Atoi(m[2])
		}
		if start < 1 || start > 65535 || end < 1 || end > 65535 || end < start {
			return "", validationError("%s范围无效：端口须在 1–65535 且范围起点不大于终点。", label)
		}
		item := strconv.Itoa(start)
		if start != end {
			item = fmt.Sprintf("%d-%d", start, end)
		}
		if !containsString(normalized, item) {
			normalized = append(normalized, item)
		}
	}
	return strings.Join(normalized, ","), nil
}

func normalizeAliasMembers(aliasType string, values []string) ([]string, error) {
	normalized := make([]string, 0, len(values))
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		var member string
		switch aliasType {
		case AliasTypeAddress:
			if strings.Contains(value, "-") {
				parts := strings.Split(value, "-")
				if len(parts) == 2 {
					startRaw := strings.TrimSpace(parts[0])
					endRaw := strings.TrimSpace(parts[1])
					start, okStart := ipv4ToInt(startRaw)
					end, okEnd := ipv4ToInt(endRaw)
					if okStart && okEnd && start <= end {
						member = intToIpv4(start) + "-" + intToIpv4(end)
					}
				}
			} else if v, ok := ipv4ToInt(value); ok {
				member = intToIpv4(v)
			}
			if member == "" {
				return nil, validationError("地址对象成员“%s”无效，请输入 IPv4 地址或起止范围（如 10.0.0.1-10.0.0.20）。", raw)
			}
		case AliasTypeNetwork:
			v, ok := normalizeIpv4Cidr(value)
			if !ok {
				return nil, validationError("网段对象成员“%s”无效，请输入 IPv4 CIDR（如 10.10.10.0/24）。", raw)
			}
			member = v
		case AliasTypePort:
			v, err := parsePort(value, fmt.Sprintf("端口对象成员“%s”", raw))
			if err != nil {
				return nil, err
			}
			if strings.Contains(v, ",") {
				return nil, validationError("端口对象成员“%s”请拆分为多个成员；每个成员为端口或 start-end 范围。", raw)
			}
			member = v
		default:
			v, ok := normalizeMac(value)
			if !ok {
				return nil, validationError("MAC 对象成员“%s”无效，请输入单播 MAC 地址。", raw)
			}
			member = v
		}
		if member == "" {
			return nil, validationError("对象成员“%s”无效。", raw)
		}
		if !containsString(normalized, member) {
			normalized = append(normalized, member)
		}
	}
	return normalized, nil
}

func aliasUsageCount(firewall FirewallSet, name string) int {
	count := 0
	for _, chain := range ChainNames {
		state := firewall[chain]
		if state == nil {
			continue
		}
		ruleSets := [][]FirewallRule{state.Rules}
		// IPv6 rules are read-only but they still reference the shared
		// firewall groups, so an alias in use there must not be deleted.
		if state.IPv6 != nil {
			ruleSets = append(ruleSets, state.IPv6.Rules)
		}
		for _, rules := range ruleSets {
			for _, rule := range rules {
				for _, ref := range []*FirewallAliasRef{rule.SourceGroup, rule.DestinationGroup, rule.SourcePortGroup, rule.DestinationPortGroup} {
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

func requireAlias(ctx *PrepareContext, ref *FirewallAliasRef, types []string, label string) (*FirewallAliasRef, error) {
	if ref == nil {
		return nil, nil
	}
	var alias *FirewallAlias
	for i := range ctx.FirewallAliases {
		if ctx.FirewallAliases[i].Name == ref.Name {
			alias = &ctx.FirewallAliases[i]
			break
		}
	}
	if alias == nil {
		return nil, validationError("%s引用的对象 %s 不存在。", label, ref.Name)
	}
	ok := false
	for _, t := range types {
		if t == alias.Type && alias.Type == ref.Type {
			ok = true
			break
		}
	}
	if !ok {
		return nil, validationError("%s引用的对象 %s 类型不匹配。", label, ref.Name)
	}
	return &FirewallAliasRef{Type: alias.Type, Name: alias.Name}, nil
}

func normalizeHost(value, label, family string) (*string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return nil, nil
	}
	if family == FirewallFamilyIPv6 {
		invalid := func() (*string, error) {
			return nil, validationError("%s必须是有效的 IPv6 地址或 CIDR 网段。", label)
		}
		if strings.Contains(trimmed, "%") {
			return invalid()
		}
		if strings.Contains(trimmed, "/") {
			prefix, err := netip.ParsePrefix(trimmed)
			if err != nil || !prefix.Addr().Is6() || prefix.Addr().Is4In6() {
				return invalid()
			}
			normalized := prefix.Masked().String()
			return &normalized, nil
		}
		addr, err := netip.ParseAddr(trimmed)
		if err != nil || !addr.Is6() || addr.Is4In6() || addr.Zone() != "" {
			return invalid()
		}
		normalized := addr.String()
		return &normalized, nil
	}
	if !isValidHostAddress(trimmed) {
		return nil, validationError("%s必须是有效的 IPv4 地址或 CIDR 网段。", label)
	}
	if strings.Contains(trimmed, "/") {
		normalized, ok := normalizeIpv4Cidr(trimmed)
		if !ok {
			return nil, validationError("%s必须是有效的 IPv4 地址或 CIDR 网段。", label)
		}
		return &normalized, nil
	}
	return &trimmed, nil
}

func nextRuleID(rules []FirewallRule, reserved []int) (int, error) {
	used := make(map[int]bool, len(rules)+len(reserved))
	for _, rule := range rules {
		used[rule.ID] = true
	}
	for _, id := range reserved {
		used[id] = true
	}
	for id := 10; id <= 999990; id += 10 {
		if !used[id] {
			return id, nil
		}
	}
	return 0, NewAppError(409, "RULE_LIMIT", "当前规则链已没有可用的规则编号。")
}

func nextNatID(rules []NatRule, reserved []int) (int, error) {
	used := make(map[int]bool, len(rules)+len(reserved))
	for _, rule := range rules {
		used[rule.ID] = true
	}
	for _, id := range reserved {
		used[id] = true
	}
	for id := 10; id <= 999990; id += 10 {
		if !used[id] {
			return id, nil
		}
	}
	return 0, NewAppError(409, "RULE_LIMIT", "端口转发规则编号已用尽。")
}

func finish(action Action, title, summary, risk string) (*PreparedChange, error) {
	operations, err := OperationsForAction(action, OperationDialect{})
	if err != nil {
		return nil, err
	}
	diff, err := DiffForAction(action, OperationDialect{})
	if err != nil {
		return nil, err
	}
	return &PreparedChange{
		Kind:       action.Type,
		Title:      title,
		Summary:    summary,
		Risk:       risk,
		Diff:       diff,
		Operations: operations,
		Action:     action,
	}, nil
}

func firewallRulesForFamily(state *FirewallChainState, family string) ([]FirewallRule, error) {
	if state == nil {
		return nil, validationError("输入参数无效：chain。")
	}
	if family == FirewallFamilyIPv6 {
		if state.IPv6 == nil {
			return nil, NewAppError(409, "IPV6_UNSUPPORTED", "当前环境不支持 IPv6 防火墙写入。")
		}
		return state.IPv6.Rules, nil
	}
	return state.Rules, nil
}

func findRule(ctx *PrepareContext, chain string, id int, family string) (*FirewallRule, error) {
	state := ctx.Firewall[chain]
	if state != nil {
		rules, err := firewallRulesForFamily(state, family)
		if err != nil {
			return nil, err
		}
		for i := range rules {
			if rules[i].ID == id {
				return &rules[i], nil
			}
		}
	}
	return nil, Errorf(404, "NOT_FOUND", "未找到%s规则 #%d。", ChainLabels[chain], id)
}

func assertNotManaged(rule *FirewallRule, action string) error {
	if rule.ManagedBy != nil && *rule.ManagedBy != "" {
		return Errorf(409, "MANAGED_RULE", "该规则由终端隔离或安全封禁托管，请先在对应页面解除后再%s。", action)
	}
	return nil
}

type pppoeMTUDraft struct {
	Name string `json:"name"`
	MTU  int    `json:"mtu"`
	MRU  int    `json:"mru"`
}

type pppoeAuthDraft struct {
	Name           string `json:"name"`
	UsernameSecret string `json:"usernameSecret"`
	PasswordSecret string `json:"passwordSecret"`
}

type pppoeCreateDraft struct {
	Name            string `json:"name"`
	Description     string `json:"description"`
	SourceInterface string `json:"sourceInterface"`
	UsernameSecret  string `json:"usernameSecret"`
	PasswordSecret  string `json:"passwordSecret"`
	MTU             *int   `json:"mtu"`
	MRU             *int   `json:"mru"`
}

type pppoeSessionDraft struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Enabled     bool   `json:"enabled"`
	MTU         *int   `json:"mtu"`
}

func validatePPPoeSessionDraft(d *pppoeSessionDraft) error {
	d.Name = strings.TrimSpace(d.Name)
	if !validPPPoeName(d.Name) {
		return validationError("PPPoE 会话名须为 pppoe<数字>。")
	}
	d.Description = strings.TrimSpace(d.Description)
	if runeLen(d.Description) > 60 || hasControl(d.Description) {
		return validationError("会话说明须为单行、最多 60 个字符。")
	}
	if d.MTU != nil && (*d.MTU < 576 || *d.MTU > 9000) {
		return validationError("MTU 须在 576–9000 之间，留空恢复默认值。")
	}
	return nil
}

type ruleFields struct {
	Family                string
	Description           string
	Action                string
	Protocol              *string
	Source                *string
	SourcePort            *string
	Destination           *string
	DestinationPort       *string
	SourceGroup           *FirewallAliasRef
	DestinationGroup      *FirewallAliasRef
	SourcePortGroup       *FirewallAliasRef
	DestinationPortGroup  *FirewallAliasRef
	InboundInterface      *string
	InboundInterfaceGroup *string
	ConnectionState       []string
	LimitRate             *string
	LimitBurst            *int
	IcmpType              *string
	IcmpCode              *string
	IcmpTypeName          *string
	Log                   bool
	Enabled               *bool
	ManagedBy             *string
	ClientID              *string
	GroupID               *string
	ID                    int
	Now                   int64
}

func makeRule(fields ruleFields) ActionFirewallRule {
	enabled := true
	if fields.Enabled != nil {
		enabled = *fields.Enabled
	}
	now := fields.Now
	family := normalizeFirewallFamily(fields.Family)
	if family == "" {
		family = FirewallFamilyIPv4
	}
	states := []string{}
	if len(fields.ConnectionState) > 0 {
		states = append(states, fields.ConnectionState...)
	}
	return ActionFirewallRule{
		Chain: "",
		FirewallRule: FirewallRule{
			ID:                    fields.ID,
			Description:           fields.Description,
			Action:                fields.Action,
			Protocol:              fields.Protocol,
			Source:                fields.Source,
			SourcePort:            fields.SourcePort,
			Destination:           fields.Destination,
			DestinationPort:       fields.DestinationPort,
			SourceGroup:           fields.SourceGroup,
			DestinationGroup:      fields.DestinationGroup,
			SourcePortGroup:       fields.SourcePortGroup,
			DestinationPortGroup:  fields.DestinationPortGroup,
			InboundInterface:      fields.InboundInterface,
			InboundInterfaceGroup: fields.InboundInterfaceGroup,
			ConnectionState:       states,
			LimitRate:             fields.LimitRate,
			LimitBurst:            fields.LimitBurst,
			IcmpType:              fields.IcmpType,
			IcmpCode:              fields.IcmpCode,
			IcmpTypeName:          fields.IcmpTypeName,
			Family:                family,
			ReadOnly:              false,
			ReadOnlyReason:        nil,
			Unsupported:           []string{},
			Enabled:               enabled,
			Log:                   fields.Log,
			Hits:                  Ptr(int64(0)),
			Bytes:                 Ptr(float64(0)),
			LastHitAt:             nil,
			CreatedAt:             Ptr(now),
			ManagedBy:             fields.ManagedBy,
			ClientID:              fields.ClientID,
			GroupID:               fields.GroupID,
		},
	}
}

func ruleFromDraft(ctx *PrepareContext, d *firewallDraft, now int64, id int, enabled bool) (ActionFirewallRule, error) {
	sourceText := ""
	if d.Source != nil {
		sourceText = *d.Source
	}
	destinationText := ""
	if d.Destination != nil {
		destinationText = *d.Destination
	}
	source, err := normalizeHost(sourceText, "源地址", d.Family)
	if err != nil {
		return ActionFirewallRule{}, err
	}
	destination, err := normalizeHost(destinationText, "目的地址", d.Family)
	if err != nil {
		return ActionFirewallRule{}, err
	}
	portProtocol := d.Protocol == "tcp" || d.Protocol == "udp" || d.Protocol == "tcp_udp"
	hasDirectPorts := d.DestinationPort.Value != "" || d.SourcePort.Value != ""
	if !portProtocol && (hasDirectPorts || d.DestinationPortGroup != nil || d.SourcePortGroup != nil) {
		return ActionFirewallRule{}, validationError("只有 TCP、UDP 或 TCP+UDP 规则可以指定端口或端口对象。")
	}
	var destinationPort, sourcePort *string
	if portProtocol {
		if v, err := parsePort(d.DestinationPort.Value, "目的端口"); err != nil {
			return ActionFirewallRule{}, err
		} else if v != "" {
			destinationPort = Ptr(v)
		}
		if v, err := parsePort(d.SourcePort.Value, "源端口"); err != nil {
			return ActionFirewallRule{}, err
		} else if v != "" {
			sourcePort = Ptr(v)
		}
	}
	sourceGroup, err := requireAlias(ctx, d.SourceGroup, []string{AliasTypeAddress, AliasTypeNetwork, AliasTypeMac}, "来源对象")
	if err != nil {
		return ActionFirewallRule{}, err
	}
	destinationGroup, err := requireAlias(ctx, d.DestinationGroup, []string{AliasTypeAddress, AliasTypeNetwork, AliasTypeMac}, "目的对象")
	if err != nil {
		return ActionFirewallRule{}, err
	}
	sourcePortGroup, err := requireAlias(ctx, d.SourcePortGroup, []string{AliasTypePort}, "源端口对象")
	if err != nil {
		return ActionFirewallRule{}, err
	}
	destinationPortGroup, err := requireAlias(ctx, d.DestinationPortGroup, []string{AliasTypePort}, "目的端口对象")
	if err != nil {
		return ActionFirewallRule{}, err
	}
	var protocol *string
	if d.Protocol != "any" {
		v := d.Protocol
		protocol = &v
	}
	if d.Family == FirewallFamilyIPv6 {
		sourceGroup, destinationGroup, sourcePortGroup, destinationPortGroup = nil, nil, nil, nil
	}
	return makeRule(ruleFields{
		Family:                d.Family,
		Description:           d.Description,
		Action:                d.Action,
		Protocol:              protocol,
		Source:                source,
		SourcePort:            sourcePort,
		Destination:           destination,
		DestinationPort:       destinationPort,
		SourceGroup:           sourceGroup,
		DestinationGroup:      destinationGroup,
		SourcePortGroup:       sourcePortGroup,
		DestinationPortGroup:  destinationPortGroup,
		InboundInterface:      d.InboundInterface,
		InboundInterfaceGroup: d.InboundInterfaceGroup,
		ConnectionState:       d.ConnectionState,
		LimitRate:             d.LimitRate,
		LimitBurst:            d.LimitBurst,
		IcmpType:              d.IcmpType,
		IcmpCode:              d.IcmpCode,
		IcmpTypeName:          d.IcmpTypeName,
		Log:                   *d.Log,
		Enabled:               &enabled,
		ID:                    id,
		Now:                   now,
	}), nil
}

// PrepareChange validates a change request against the current router state and
// returns the reviewable change: title, summary, risk, diff, VyOS operations and
// the concrete action to execute later.
func PrepareChange(ctx PrepareContext, input json.RawMessage, now int64) (*PreparedChange, error) {
	typ, payload, err := parseChangeEnvelope(input)
	if err != nil {
		return nil, err
	}
	return prepareTypedChange(&ctx, typ, payload, now)
}

func parseChangeEnvelope(input json.RawMessage) (string, json.RawMessage, error) {
	var env map[string]json.RawMessage
	if err := json.Unmarshal(input, &env); err != nil || env == nil {
		return "", nil, validationError("变更请求格式无效。")
	}
	rawType, ok := env["type"]
	if !ok {
		return "", nil, validationError("缺少变更类型。")
	}
	var typ string
	if err := json.Unmarshal(rawType, &typ); err != nil {
		return "", nil, validationError("缺少变更类型。")
	}
	payload := env["payload"]
	if len(payload) == 0 || string(bytes.TrimSpace(payload)) == "null" {
		payload = json.RawMessage("{}")
	}
	return typ, payload, nil
}

func prepareTypedChange(ctx *PrepareContext, typ string, payload json.RawMessage, now int64) (*PreparedChange, error) {
	switch typ {
	case ActFirewallRuleAdd:
		d, err := decodeStrict[firewallDraft](payload)
		if err != nil {
			return nil, err
		}
		if err := requireKeys(payload, "log"); err != nil {
			return nil, err
		}
		if err := validateFirewallDraft(&d); err != nil {
			return nil, err
		}
		state := ctx.Firewall[d.Chain]
		rules, err := firewallRulesForFamily(state, d.Family)
		if err != nil {
			return nil, err
		}
		id, err := nextRuleID(rules, ctx.Reserved.firewallForFamily(d.Chain, d.Family))
		if err != nil {
			return nil, err
		}
		rule, err := ruleFromDraft(ctx, &d, now, id, true)
		if err != nil {
			return nil, err
		}
		rule.Chain = d.Chain
		action := NewAction(ActFirewallRuleAdd, FirewallRuleAddPayload{Rule: rule})
		risk := "medium"
		if d.Action == "accept" {
			risk = "low"
		}
		return finish(action, firewallActionTitle("新增", d.Family, fmt.Sprintf("防火墙规则 #%d", id)), fmt.Sprintf("%s%s · %s · %s", firewallFamilyTitle(d.Family), ChainLabels[d.Chain], d.Description, d.Action), risk)

	case ActFirewallRuleEdit:
		d, err := decodeStrict[firewallDraft](payload)
		if err != nil {
			return nil, err
		}
		if err := requireKeys(payload, "id", "log"); err != nil {
			return nil, err
		}
		if d.ID < 1 || d.ID > 999999 {
			return nil, validationError("输入参数无效：id。")
		}
		if err := validateFirewallDraft(&d); err != nil {
			return nil, err
		}
		existing, err := findRule(ctx, d.Chain, d.ID, d.Family)
		if err != nil {
			return nil, err
		}
		if err := assertNotManaged(existing, "编辑"); err != nil {
			return nil, err
		}
		if err := assertWritableRule(existing, "编辑", d.Family); err != nil {
			return nil, err
		}
		rule, err := ruleFromDraft(ctx, &d, now, d.ID, existing.Enabled)
		if err != nil {
			return nil, err
		}
		rule.Chain = d.Chain
		if existing.CreatedAt != nil {
			rule.CreatedAt = existing.CreatedAt
		}
		rule.Hits = existing.Hits
		rule.Bytes = existing.Bytes
		rule.LastHitAt = existing.LastHitAt
		previous := ActionFirewallRule{FirewallRule: *existing, Chain: d.Chain}
		action := NewAction(ActFirewallRuleEdit, FirewallRuleEditPayload{Rule: rule, Previous: previous})
		risk := "medium"
		if rule.Action == "accept" {
			risk = "low"
		}
		return finish(action, firewallActionTitle("修改", d.Family, fmt.Sprintf("防火墙规则 #%d", d.ID)), fmt.Sprintf("%s%s · %s → %s", firewallFamilyTitle(d.Family), ChainLabels[d.Chain], existing.Description, rule.Description), risk)

	case ActFirewallDefaultSet:
		if err := requireKeys(payload, "chain", "defaultAction"); err != nil {
			return nil, err
		}
		var d FirewallDefaultPayload
		if err := json.Unmarshal(payload, &d); err != nil {
			return nil, validationError("输入参数无效。")
		}
		if err := strictFieldsWithOptional(payload, []string{"family"}, "chain", "defaultAction"); err != nil {
			return nil, err
		}
		if !validChain(d.Chain) || (d.DefaultAction != "accept" && d.DefaultAction != "drop") {
			return nil, validationError("输入参数无效。")
		}
		d.Family = normalizeFirewallFamily(d.Family)
		if d.Family == "" {
			return nil, validationError("输入参数无效：family。")
		}
		state := ctx.Firewall[d.Chain]
		if state == nil {
			return nil, validationError("输入参数无效。")
		}
		current := state.DefaultAction
		if d.Family == FirewallFamilyIPv6 {
			if state.IPv6 == nil {
				return nil, NewAppError(409, "IPV6_UNSUPPORTED", "当前环境不支持 IPv6 防火墙写入。")
			}
			current = state.IPv6.DefaultAction
		}
		if current == d.DefaultAction {
			return nil, Errorf(409, "NO_CHANGE", "%s链默认动作已经是 %s。", ChainLabels[d.Chain], d.DefaultAction)
		}
		action := NewAction(ActFirewallDefaultSet, FirewallDefaultPayload{Chain: d.Chain, DefaultAction: d.DefaultAction, Family: d.Family})
		risk := "medium"
		if d.DefaultAction == "drop" {
			risk = "high"
		}
		return finish(action, firewallActionTitle("修改", d.Family, ChainLabels[d.Chain]+"链默认动作"), current+" → "+d.DefaultAction, risk)

	case ActFirewallAliasAdd:
		d, err := decodeStrict[aliasDraft](payload)
		if err != nil {
			return nil, err
		}
		if err := validateAliasDraft(&d); err != nil {
			return nil, err
		}
		for _, item := range ctx.FirewallAliases {
			if strings.EqualFold(item.Name, d.Name) {
				return nil, Errorf(409, "ALIAS_EXISTS", "防火墙对象 %s 已存在。", d.Name)
			}
		}
		members, err := normalizeAliasMembers(d.Type, d.Members)
		if err != nil {
			return nil, err
		}
		description := ""
		if d.Description != nil {
			description = *d.Description
		}
		alias := FirewallAlias{Name: d.Name, Type: d.Type, Description: description, Members: members, UsedBy: 0, CreatedAt: Ptr(now)}
		action := NewAction(ActFirewallAliasAdd, FirewallAliasPayload{Alias: alias})
		return finish(action, "新建防火墙对象 "+alias.Name, fmt.Sprintf("%s · %d 个成员", FirewallAliasVyos[alias.Type].Label, len(alias.Members)), "low")

	case ActFirewallAliasUpdate:
		d, err := decodeStrict[aliasDraft](payload)
		if err != nil {
			return nil, err
		}
		if err := validateAliasDraft(&d); err != nil {
			return nil, err
		}
		var existing *FirewallAlias
		for i := range ctx.FirewallAliases {
			if ctx.FirewallAliases[i].Name == d.Name {
				existing = &ctx.FirewallAliases[i]
				break
			}
		}
		if existing == nil {
			return nil, Errorf(404, "NOT_FOUND", "未找到防火墙对象 %s。", d.Name)
		}
		if existing.Type != d.Type {
			return nil, validationError("对象类型不可修改，请新建对象后迁移引用。")
		}
		members, err := normalizeAliasMembers(d.Type, d.Members)
		if err != nil {
			return nil, err
		}
		description := ""
		if d.Description != nil {
			description = *d.Description
		}
		alias := *existing
		alias.Description = description
		alias.Members = members
		alias.UsedBy = aliasUsageCount(ctx.Firewall, existing.Name)
		if alias.Description == existing.Description && strings.Join(alias.Members, "\n") == strings.Join(existing.Members, "\n") {
			return nil, NewAppError(409, "NO_CHANGE", "对象描述与成员均未变化。")
		}
		action := NewAction(ActFirewallAliasUpdate, FirewallAliasUpdatePayload{Alias: alias, Previous: *existing})
		risk := "low"
		if existing.UsedBy > 0 {
			risk = "medium"
		}
		return finish(action, "更新防火墙对象 "+alias.Name, fmt.Sprintf("%s · %d → %d 个成员", FirewallAliasVyos[alias.Type].Label, len(existing.Members), len(alias.Members)), risk)

	case ActFirewallAliasDelete:
		if err := requireKeys(payload, "name"); err != nil {
			return nil, err
		}
		if err := strictFields(payload, "name"); err != nil {
			return nil, err
		}
		var d struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(payload, &d); err != nil {
			return nil, validationError("输入参数无效。")
		}
		name, err := validateAliasName(d.Name)
		if err != nil {
			return nil, err
		}
		var existing *FirewallAlias
		for i := range ctx.FirewallAliases {
			if ctx.FirewallAliases[i].Name == name {
				existing = &ctx.FirewallAliases[i]
				break
			}
		}
		if existing == nil {
			return nil, Errorf(404, "NOT_FOUND", "未找到防火墙对象 %s。", name)
		}
		usedBy := aliasUsageCount(ctx.Firewall, existing.Name)
		if usedBy > 0 {
			return nil, Errorf(409, "ALIAS_IN_USE", "对象 %s 正被 %d 条规则引用，请先修改或删除引用它的规则。", existing.Name, usedBy)
		}
		alias := *existing
		alias.UsedBy = usedBy
		action := NewAction(ActFirewallAliasDelete, FirewallAliasPayload{Alias: alias})
		return finish(action, "删除防火墙对象 "+existing.Name, fmt.Sprintf("%s · %d 个成员", FirewallAliasVyos[existing.Type].Label, len(existing.Members)), "medium")

	case ActFirewallRuleToggle:
		d, err := decodeToggleDraft(payload, true)
		if err != nil {
			return nil, err
		}
		if err := requireKeys(payload, "enabled"); err != nil {
			return nil, err
		}
		if !validChain(d.Chain) {
			return nil, validationError("输入参数无效：chain。")
		}
		rule, err := findRule(ctx, d.Chain, d.ID, d.Family)
		if err != nil {
			return nil, err
		}
		if err := assertNotManaged(rule, "启用或禁用"); err != nil {
			return nil, err
		}
		if err := assertWritableRule(rule, "启用或禁用", d.Family); err != nil {
			return nil, err
		}
		if rule.Enabled == d.Enabled {
			state := "禁用"
			if d.Enabled {
				state = "启用"
			}
			return nil, Errorf(409, "NO_CHANGE", "规则 #%d 已处于%s状态。", d.ID, state)
		}
		action := NewAction(ActFirewallRuleToggle, FirewallRuleTogglePayload{Chain: d.Chain, ID: d.ID, Enabled: d.Enabled, Family: d.Family})
		verb := "禁用"
		if d.Enabled {
			verb = "启用"
		}
		return finish(action, firewallActionTitle(verb, d.Family, fmt.Sprintf("防火墙规则 #%d", d.ID)), firewallFamilyTitle(d.Family)+ChainLabels[d.Chain]+" · "+rule.Description, "medium")

	case ActFirewallRuleDelete:
		d, err := decodeToggleDraft(payload, false)
		if err != nil {
			return nil, err
		}
		if !validChain(d.Chain) {
			return nil, validationError("输入参数无效：chain。")
		}
		rule, err := findRule(ctx, d.Chain, d.ID, d.Family)
		if err != nil {
			return nil, err
		}
		if err := assertNotManaged(rule, "删除"); err != nil {
			return nil, err
		}
		if err := assertWritableRule(rule, "删除", d.Family); err != nil {
			return nil, err
		}
		action := NewAction(ActFirewallRuleDelete, FirewallRuleDeletePayload{Chain: d.Chain, ID: d.ID, Family: d.Family})
		return finish(action, firewallActionTitle("删除", d.Family, fmt.Sprintf("防火墙规则 #%d", d.ID)), firewallFamilyTitle(d.Family)+ChainLabels[d.Chain]+" · "+rule.Description, "medium")

	case ActNatRuleAdd:
		d, err := decodeStrict[natDraft](payload)
		if err != nil {
			return nil, err
		}
		description, err := validateDescription(d.Description)
		if err != nil {
			return nil, err
		}
		d.Description = description
		if d.Protocol != "tcp" && d.Protocol != "udp" && d.Protocol != "tcp_udp" {
			return nil, validationError("输入参数无效：protocol。")
		}
		d.InboundInterface = strings.TrimSpace(d.InboundInterface)
		if d.InboundInterface == "" {
			return nil, validationError("请选择入站接口")
		}
		if runeLen(d.InboundInterface) > 24 {
			return nil, validationError("输入参数无效：inboundInterface。")
		}
		d.InternalAddress = strings.TrimSpace(d.InternalAddress)
		if d.InternalAddress == "" {
			return nil, validationError("请输入内部地址")
		}
		if d.ExternalPort < 1 || d.ExternalPort > 65535 || d.InternalPort < 1 || d.InternalPort > 65535 {
			return nil, validationError("端口范围为 1–65535")
		}
		if !isValidIpv4(d.InternalAddress) {
			return nil, validationError("内部地址必须是有效的 IPv4 地址。")
		}
		interfaceFound := false
		for _, iface := range ctx.Interfaces {
			if iface.Name == d.InboundInterface {
				interfaceFound = true
				break
			}
		}
		if !interfaceFound {
			return nil, validationError("入站接口 %s 不存在。", d.InboundInterface)
		}
		var sourceCidr *string
		if d.SourceCidr != nil {
			trimmed := strings.TrimSpace(*d.SourceCidr)
			if runeLen(trimmed) > 64 {
				return nil, validationError("输入参数无效：sourceCidr。")
			}
			if trimmed != "" {
				normalized, ok := normalizeIpv4Cidr(trimmed)
				if !ok {
					return nil, validationError("来源网段必须是有效的 IPv4 CIDR。")
				}
				sourceCidr = &normalized
			}
		}
		for _, rule := range ctx.NatRules {
			if rule.Enabled && rule.Protocol == d.Protocol && rule.ExternalPort == d.ExternalPort {
				return nil, Errorf(409, "PORT_CONFLICT", "外部端口 %d/%s 已被规则 #%d 使用。", d.ExternalPort, strings.ToUpper(d.Protocol), rule.ID)
			}
		}
		id, err := nextNatID(ctx.NatRules, ctx.Reserved.natIDs())
		if err != nil {
			return nil, err
		}
		rule := NatRule{
			ID:               id,
			Description:      d.Description,
			Protocol:         d.Protocol,
			InboundInterface: d.InboundInterface,
			ExternalPort:     d.ExternalPort,
			InternalAddress:  d.InternalAddress,
			InternalPort:     d.InternalPort,
			SourceCidr:       sourceCidr,
			Enabled:          true,
			Hits:             Ptr(int64(0)),
			Bytes:            Ptr(float64(0)),
			CreatedAt:        Ptr(now),
		}
		action := NewAction(ActNatRuleAdd, NatRulePayload{Rule: rule})
		return finish(action, fmt.Sprintf("新增端口转发 #%d", id), fmt.Sprintf("%s :%d/%s → %s:%d", d.InboundInterface, d.ExternalPort, strings.ToUpper(d.Protocol), d.InternalAddress, d.InternalPort), "low")

	case ActNatRuleToggle:
		if err := requireKeys(payload, "id", "enabled"); err != nil {
			return nil, err
		}
		if err := strictFields(payload, "id", "enabled"); err != nil {
			return nil, err
		}
		var d NatRuleTogglePayload
		if err := json.Unmarshal(payload, &d); err != nil {
			return nil, validationError("输入参数无效。")
		}
		if d.ID < 1 || d.ID > 999999 {
			return nil, validationError("输入参数无效：id。")
		}
		var rule *NatRule
		for i := range ctx.NatRules {
			if ctx.NatRules[i].ID == d.ID {
				rule = &ctx.NatRules[i]
				break
			}
		}
		if rule == nil {
			return nil, Errorf(404, "NOT_FOUND", "未找到端口转发规则 #%d。", d.ID)
		}
		if rule.Enabled == d.Enabled {
			state := "禁用"
			if d.Enabled {
				state = "启用"
			}
			return nil, Errorf(409, "NO_CHANGE", "端口转发规则 #%d 已处于%s状态。", d.ID, state)
		}
		fwIDs, dnatIDs, snatIDs := findDnatCompanions(ctx, d.ID)
		action := NewAction(ActNatRuleToggle, NatRuleTogglePayload{
			ID:                   d.ID,
			Enabled:              d.Enabled,
			CompanionFirewallIDs: fwIDs,
			CompanionDnatIDs:     dnatIDs,
			CompanionSnatIDs:     snatIDs,
		})
		verb := "禁用"
		if d.Enabled {
			verb = "启用"
		}
		summary := rule.Description
		if total := len(fwIDs) + len(dnatIDs) + len(snatIDs); total > 0 {
			summary = fmt.Sprintf("%s（同步%s %d 条联动规则）", rule.Description, verb, total)
		}
		return finish(action, fmt.Sprintf("%s端口转发 #%d", verb, d.ID), summary, "medium")

	case ActNatRuleDelete:
		if err := requireKeys(payload, "id"); err != nil {
			return nil, err
		}
		if err := strictFields(payload, "id"); err != nil {
			return nil, err
		}
		var d NatRuleDeletePayload
		if err := json.Unmarshal(payload, &d); err != nil {
			return nil, validationError("输入参数无效。")
		}
		if d.ID < 1 || d.ID > 999999 {
			return nil, validationError("输入参数无效：id。")
		}
		var rule *NatRule
		for i := range ctx.NatRules {
			if ctx.NatRules[i].ID == d.ID {
				rule = &ctx.NatRules[i]
				break
			}
		}
		if rule == nil {
			return nil, Errorf(404, "NOT_FOUND", "未找到端口转发规则 #%d。", d.ID)
		}
		fwIDs, dnatIDs, snatIDs := findDnatCompanions(ctx, d.ID)
		action := NewAction(ActNatRuleDelete, NatRuleDeletePayload{
			ID:                   d.ID,
			CompanionFirewallIDs: fwIDs,
			CompanionDnatIDs:     dnatIDs,
			CompanionSnatIDs:     snatIDs,
		})
		summary := rule.Description
		if total := len(fwIDs) + len(dnatIDs) + len(snatIDs); total > 0 {
			summary = fmt.Sprintf("%s（同步清理 %d 条联动放行/回流规则）", rule.Description, total)
		}
		return finish(action, fmt.Sprintf("删除端口转发 #%d", d.ID), summary, "medium")

	case ActRouteAdd:
		d, err := decodeStrict[routeDraft](payload)
		if err != nil {
			return nil, err
		}
		if err := validateRouteDraft(&d); err != nil {
			return nil, err
		}
		destination, ok := normalizeIpv4Cidr(d.Destination)
		if !ok {
			return nil, validationError("目标网段必须是有效的 IPv4 CIDR，例如 10.20.0.0/16。")
		}
		if !isValidNextHop(d.NextHop) {
			return nil, validationError("下一跳必须是有效的单播 IPv4 地址。")
		}
		for _, route := range ctx.Routes {
			if route.Destination == destination {
				return nil, Errorf(409, "ROUTE_EXISTS", "目标网段 %s 已存在静态路由或由其他静态路由类型占用。", destination)
			}
		}
		for _, dest := range ctx.Reserved.routeDestinations() {
			if dest == destination {
				return nil, Errorf(409, "ROUTE_EXISTS", "目标网段 %s 已存在静态路由或由其他静态路由类型占用。", destination)
			}
		}
		description := "静态路由"
		if d.Description != nil && *d.Description != "" {
			description = *d.Description
		}
		route := StaticRoute{Destination: destination, NextHop: d.NextHop, Description: description, Enabled: true, CreatedAt: Ptr(now)}
		action := NewAction(ActRouteAdd, RoutePayload{Route: route})
		return finish(action, "新增静态路由 "+destination, "下一跳 "+route.NextHop+" · "+route.Description, "low")

	case ActRouteToggle:
		if err := requireKeys(payload, "destination", "enabled"); err != nil {
			return nil, err
		}
		if err := strictFields(payload, "destination", "enabled"); err != nil {
			return nil, err
		}
		var d RouteTogglePayload
		if err := json.Unmarshal(payload, &d); err != nil {
			return nil, validationError("输入参数无效。")
		}
		d.Destination = strings.TrimSpace(d.Destination)
		if d.Destination == "" {
			return nil, validationError("输入参数无效：destination。")
		}
		var route *StaticRoute
		for i := range ctx.Routes {
			if ctx.Routes[i].Destination == d.Destination {
				route = &ctx.Routes[i]
				break
			}
		}
		if route == nil {
			return nil, Errorf(404, "NOT_FOUND", "未找到静态路由 %s。", d.Destination)
		}
		if route.Enabled == d.Enabled {
			state := "禁用"
			if d.Enabled {
				state = "启用"
			}
			return nil, Errorf(409, "NO_CHANGE", "静态路由 %s 已处于%s状态。", d.Destination, state)
		}
		action := NewAction(ActRouteToggle, RouteTogglePayload{Destination: d.Destination, Enabled: d.Enabled})
		verb := "禁用"
		if d.Enabled {
			verb = "启用"
		}
		return finish(action, fmt.Sprintf("%s静态路由 %s", verb, d.Destination), route.Description, "medium")

	case ActRouteDelete:
		if err := requireKeys(payload, "destination"); err != nil {
			return nil, err
		}
		if err := strictFields(payload, "destination"); err != nil {
			return nil, err
		}
		var d RouteDeletePayload
		if err := json.Unmarshal(payload, &d); err != nil {
			return nil, validationError("输入参数无效。")
		}
		d.Destination = strings.TrimSpace(d.Destination)
		if d.Destination == "" {
			return nil, validationError("输入参数无效：destination。")
		}
		var route *StaticRoute
		for i := range ctx.Routes {
			if ctx.Routes[i].Destination == d.Destination {
				route = &ctx.Routes[i]
				break
			}
		}
		if route == nil {
			return nil, Errorf(404, "NOT_FOUND", "未找到静态路由 %s。", d.Destination)
		}
		action := NewAction(ActRouteDelete, RouteDeletePayload{Destination: d.Destination})
		return finish(action, "删除静态路由 "+d.Destination, "下一跳 "+route.NextHop+" · "+route.Description, "medium")

	case ActInterfaceAdminSet, ActInterfaceVirtualCreate, ActInterfaceVirtualDelete, ActInterfaceBridgeMemberSet:
		return prepareInterfaceChange(ctx, typ, payload, now)

	case ActInterfaceDescSet:
		if err := requireKeys(payload, "name", "description"); err != nil {
			return nil, err
		}
		if err := strictFields(payload, "name", "description"); err != nil {
			return nil, err
		}
		var d struct {
			Name        string `json:"name"`
			Description string `json:"description"`
		}
		if err := json.Unmarshal(payload, &d); err != nil {
			return nil, validationError("输入参数无效。")
		}
		d.Name = strings.TrimSpace(d.Name)
		d.Description = strings.TrimSpace(d.Description)
		if d.Name == "" || runeLen(d.Name) > 24 {
			return nil, validationError("输入参数无效：name。")
		}
		if runeLen(d.Description) > 80 {
			return nil, validationError("接口描述不能超过 80 个字符")
		}
		if hasControl(d.Description) {
			return nil, validationError("描述不能包含控制字符")
		}
		var iface *InterfaceInfo
		for i := range ctx.Interfaces {
			if ctx.Interfaces[i].Name == d.Name {
				iface = &ctx.Interfaces[i]
				break
			}
		}
		if iface == nil {
			return nil, Errorf(404, "NOT_FOUND", "未找到接口 %s。", d.Name)
		}
		if iface.Description == d.Description {
			return nil, NewAppError(409, "NO_CHANGE", "接口描述没有变化。")
		}
		action := NewAction(ActInterfaceDescSet, InterfaceDescriptionPayload{Name: iface.Name, Type: iface.Type, Description: d.Description})
		summary := "清空接口描述"
		if d.Description != "" {
			summary = "更新为「" + d.Description + "」"
		}
		// VyOS re-applies the interface config script even for a description
		// change. Ethernet/DHCP management links can release and renew their
		// address, temporarily dropping SSH/HTTP; never label this low risk.
		risk := "medium"
		notice := "可能短暂中断该接口流量"
		switch strings.ToLower(iface.Type) {
		case "ethernet", "bridge", "bonding":
			risk = "high"
			notice = "若为 DHCP 或管理口，可能释放并续租地址，SSH/HTTP 会短暂中断；请保留备用访问"
		}
		return finish(action, "修改接口 "+iface.Name+" 描述", summary+" · "+notice, risk)

	case ActClientBlock:
		clientID, err := decodeClientIDPayload(payload)
		if err != nil {
			return nil, err
		}
		client := findClientByID(ctx, clientID)
		if client == nil {
			return nil, NewAppError(404, "NOT_FOUND", "未找到该终端。")
		}
		target, err := parseClientBlockTarget(client.IP)
		if err != nil {
			return nil, err
		}
		if err := validateClientBlockTarget(ctx, target); err != nil {
			return nil, err
		}
		if _, existing, blocked := clientManagedRules(ctx.Firewall, client.ID); blocked {
			return nil, Errorf(409, "ALREADY_BLOCKED", "该终端已处于隔离状态（规则 #%d）。", existing.ID)
		}
		family := FirewallFamilyIPv4
		if target.Is6() {
			family = FirewallFamilyIPv6
		}
		var forwardRules []FirewallRule
		if forward := ctx.Firewall[ChainForward]; forward != nil {
			if family == FirewallFamilyIPv6 {
				if forward.IPv6 == nil {
					return nil, NewAppError(409, "IPV6_UNSUPPORTED", "当前环境不支持 IPv6 防火墙写入。")
				}
				forwardRules = forward.IPv6.Rules
			} else {
				forwardRules = forward.Rules
			}
		} else if family == FirewallFamilyIPv6 {
			return nil, NewAppError(409, "IPV6_UNSUPPORTED", "当前环境不支持 IPv6 防火墙写入。")
		}
		id, err := nextRuleID(forwardRules, ctx.Reserved.firewallForFamily(ChainForward, family))
		if err != nil {
			return nil, err
		}
		description := truncateRunes("隔离终端 · "+client.Name, 80)
		rule := makeRule(ruleFields{
			Family: family, Description: description, Action: "drop", Source: Ptr(target.String()), Log: true,
			ManagedBy: Ptr("client"), ClientID: Ptr(client.ID), ID: id, Now: now,
		})
		rule.Chain = ChainForward
		action := NewAction(ActClientBlock, ClientBlockPayload{ClientID: client.ID, Rule: rule})
		summary := "在转发链丢弃来自 " + target.String() + " 的全部流量"
		if family == FirewallFamilyIPv6 {
			summary = "在 IPv6 转发链丢弃来自 " + target.String() + " 的全部流量"
		}
		return finish(action, "隔离终端 "+client.Name, summary, "medium")

	case ActClientUnblock:
		clientID, err := decodeClientIDPayload(payload)
		if err != nil {
			return nil, err
		}
		client := findClientByID(ctx, clientID)
		if client == nil {
			return nil, NewAppError(404, "NOT_FOUND", "未找到该终端。")
		}
		refs, firstEnabled, blocked := clientManagedRules(ctx.Firewall, client.ID)
		if !blocked {
			return nil, NewAppError(409, "NOT_BLOCKED", "该终端当前没有被隔离。")
		}
		legacyRuleID := 0
		for _, ref := range refs {
			if ref.Family == FirewallFamilyIPv4 && ref.Chain == ChainForward {
				legacyRuleID = ref.ID
				break
			}
		}
		action := NewAction(ActClientUnblock, ClientUnblockPayload{ClientID: client.ID, RuleID: legacyRuleID, Rules: refs})
		summary := fmt.Sprintf("移除转发链隔离规则 #%d", firstEnabled.ID)
		if len(refs) != 1 || firstEnabled.Family != FirewallFamilyIPv4 || firstEnabled.Chain != ChainForward {
			summary = fmt.Sprintf("移除 %d 条终端托管规则", len(refs))
		}
		return finish(action, "解除终端隔离 "+client.Name, summary, "low")

	case ActSecurityBlockSource:
		d, err := decodeStrict[struct {
			IP      string  `json:"ip"`
			Reason  string  `json:"reason"`
			EventID *string `json:"eventId"`
		}](payload)
		if err != nil {
			return nil, err
		}
		if err := requireKeys(payload, "ip", "reason"); err != nil {
			return nil, err
		}
		d.IP = strings.TrimSpace(d.IP)
		d.Reason = strings.TrimSpace(d.Reason)
		if d.IP == "" {
			return nil, validationError("请输入要封禁的 IP 地址")
		}
		if d.Reason == "" {
			return nil, validationError("请输入封禁原因")
		}
		if runeLen(d.Reason) > 40 {
			return nil, validationError("封禁原因不能超过 40 个字符")
		}
		if hasControl(d.Reason) {
			return nil, validationError("原因不能包含控制字符")
		}
		eventID := ""
		if d.EventID != nil {
			eventID = strings.TrimSpace(*d.EventID)
			if runeLen(eventID) > 80 {
				return nil, validationError("输入参数无效：eventId。")
			}
		}
		if !isValidIpv4(d.IP) {
			return nil, validationError("当前仅支持封禁单个 IPv4 地址。")
		}
		for _, chain := range []string{ChainForward, ChainInput} {
			state := ctx.Firewall[chain]
			if state == nil {
				continue
			}
			for _, rule := range state.Rules {
				if strDeref(rule.ManagedBy) == "security" && strDeref(rule.Source) == d.IP && rule.Enabled {
					return nil, Errorf(409, "ALREADY_BLOCKED", "%s 已在封禁列表中。", d.IP)
				}
			}
		}
		groupID := "sec-" + randomUUID()[:8]
		description := truncateRunes("安全封禁 · "+d.Reason, 80)
		forwardID, err := nextRuleID(rulesOf(ctx.Firewall[ChainForward]), ctx.Reserved.firewall(ChainForward))
		if err != nil {
			return nil, err
		}
		inputID, err := nextRuleID(rulesOf(ctx.Firewall[ChainInput]), ctx.Reserved.firewall(ChainInput))
		if err != nil {
			return nil, err
		}
		makeBlockRule := func(chain string, id int) ActionFirewallRule {
			rule := makeRule(ruleFields{
				Description: description, Action: "drop", Source: Ptr(d.IP), Log: true,
				ManagedBy: Ptr("security"), GroupID: Ptr(groupID), ID: id, Now: now,
			})
			rule.Chain = chain
			return rule
		}
		forwardRule := makeBlockRule(ChainForward, forwardID)
		inputRule := makeBlockRule(ChainInput, inputID)
		action := NewAction(ActSecurityBlockSource, SecurityBlockSourcePayload{
			IP: d.IP, Reason: d.Reason, EventID: eventID, GroupID: groupID,
			Rules: []ActionFirewallRule{forwardRule, inputRule},
		})
		return finish(action, "封禁威胁源 "+d.IP, "在转发链与管理面入站链同时丢弃该来源 · "+d.Reason, "medium")

	case ActSecurityUnblock:
		if err := requireKeys(payload, "groupId"); err != nil {
			return nil, err
		}
		if err := strictFields(payload, "groupId"); err != nil {
			return nil, err
		}
		var d struct {
			GroupID string `json:"groupId"`
		}
		if err := json.Unmarshal(payload, &d); err != nil {
			return nil, validationError("输入参数无效。")
		}
		groupID := strings.TrimSpace(d.GroupID)
		if groupID == "" || runeLen(groupID) > 80 {
			return nil, validationError("输入参数无效：groupId。")
		}
		var rules []ChainRuleRef
		for _, chain := range ChainNames {
			state := ctx.Firewall[chain]
			if state == nil {
				continue
			}
			for _, rule := range state.Rules {
				if strDeref(rule.ManagedBy) == "security" && strDeref(rule.GroupID) == groupID {
					rules = append(rules, ChainRuleRef{Chain: chain, ID: rule.ID})
				}
			}
		}
		if len(rules) == 0 {
			return nil, NewAppError(404, "NOT_FOUND", "未找到对应的封禁规则组。")
		}
		ip := ""
		for _, chain := range []string{ChainForward, ChainInput} {
			state := ctx.Firewall[chain]
			if state == nil {
				continue
			}
			found := false
			for _, rule := range state.Rules {
				if strDeref(rule.GroupID) == groupID {
					ip = strDeref(rule.Source)
					found = true
					break
				}
			}
			if found {
				break
			}
		}
		action := NewAction(ActSecurityUnblock, SecurityUnblockSourcePayload{GroupID: groupID, IP: ip, Rules: rules})
		return finish(action, "解除封禁 "+ip, fmt.Sprintf("移除 %d 条关联封禁规则", len(rules)), "medium")

	case ActDhcpReservationAdd:
		d, err := decodeStrict[reservationDraft](payload)
		if err != nil {
			return nil, err
		}
		if err := requireKeys(payload, "hostname", "ip", "mac", "networkName", "subnet"); err != nil {
			return nil, err
		}
		pool, mac, err := validateReservationDraft(ctx, &d, "")
		if err != nil {
			return nil, err
		}
		id := "res-" + randomUUID()[:8]
		if ctx.Mode == ModeLive {
			id = d.Hostname
		}
		reservation := DhcpReservation{ID: id, Hostname: d.Hostname, IP: d.IP, Mac: mac, NetworkName: pool.NetworkName, Subnet: pool.Subnet, CreatedAt: Ptr(now)}
		action := NewAction(ActDhcpReservationAdd, DhcpReservationPayload{Reservation: reservation})
		return finish(action, "添加静态地址分配 "+reservation.Hostname, fmt.Sprintf("%s · %s · %s", reservation.IP, reservation.Mac, pool.NetworkName), "low")

	case ActDhcpReservationImport:
		d, err := decodeStrict[reservationImportDraft](payload)
		if err != nil {
			return nil, err
		}
		if err := requireKeys(payload, "networkName", "subnet", "csv"); err != nil {
			return nil, err
		}
		reservations, rowErrors, err := ValidateReservationImport(DhcpData{
			Pools: ctx.DHCP.Pools, Leases: ctx.DHCP.Leases, Reservations: ctx.DHCP.Reservations,
		}, d.NetworkName, d.Subnet, d.CSV, ctx.Mode)
		if err != nil {
			return nil, err
		}
		if len(rowErrors) > 0 {
			return nil, reservationImportFailedError(rowErrors)
		}
		networkName := strings.TrimSpace(d.NetworkName)
		subnet := strings.TrimSpace(d.Subnet)
		for i := range reservations {
			reservations[i].CreatedAt = Ptr(now)
		}
		action := NewAction(ActDhcpReservationImport, DhcpReservationImportPayload{
			NetworkName: networkName, Subnet: subnet, Reservations: reservations,
		})
		return finish(action, fmt.Sprintf("批量导入 %d 条静态地址分配", len(reservations)), fmt.Sprintf("%s · %s · 新增 %d 条", networkName, subnet, len(reservations)), "low")

	case ActDhcpReservationUpdate:
		draft, err := decodeStrict[reservationUpdateDraft](payload)
		if err != nil {
			return nil, err
		}
		if err := requireKeys(payload, "id", "hostname", "ip", "mac", "networkName", "subnet"); err != nil {
			return nil, err
		}
		draft.ID = strings.TrimSpace(draft.ID)
		if draft.ID == "" || runeLen(draft.ID) > 80 {
			return nil, validationError("输入参数无效：id。")
		}
		var existing *DhcpReservation
		for i := range ctx.DHCP.Reservations {
			if ctx.DHCP.Reservations[i].ID == draft.ID {
				existing = &ctx.DHCP.Reservations[i]
				break
			}
		}
		if existing == nil {
			return nil, NewAppError(404, "NOT_FOUND", "未找到该静态地址分配。")
		}
		d := reservationDraft{
			Hostname: draft.Hostname, IP: draft.IP, Mac: draft.Mac,
			NetworkName: draft.NetworkName, Subnet: draft.Subnet,
		}
		pool, mac, err := validateReservationDraft(ctx, &d, existing.ID)
		if err != nil {
			return nil, err
		}
		id := existing.ID
		if ctx.Mode == ModeLive {
			id = d.Hostname
		}
		updated := DhcpReservation{
			ID: id, Hostname: d.Hostname, IP: d.IP, Mac: mac,
			NetworkName: pool.NetworkName, Subnet: pool.Subnet, CreatedAt: existing.CreatedAt,
		}
		if updated.ID == existing.ID && updated.Hostname == existing.Hostname && updated.IP == existing.IP &&
			updated.Mac == existing.Mac && updated.NetworkName == existing.NetworkName && updated.Subnet == existing.Subnet {
			return nil, Errorf(409, "NO_CHANGE", "静态地址分配没有变化。")
		}
		action := NewAction(ActDhcpReservationUpdate, DhcpReservationUpdatePayload{Reservation: updated, Previous: *existing})
		return finish(action, "更新静态地址分配 "+updated.Hostname, fmt.Sprintf("%s · %s · %s", updated.IP, updated.Mac, pool.NetworkName), "medium")

	case ActDhcpReservationDel:
		if err := requireKeys(payload, "id"); err != nil {
			return nil, err
		}
		if err := strictFields(payload, "id"); err != nil {
			return nil, err
		}
		var d struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(payload, &d); err != nil {
			return nil, validationError("输入参数无效。")
		}
		id := strings.TrimSpace(d.ID)
		if id == "" || runeLen(id) > 80 {
			return nil, validationError("输入参数无效：id。")
		}
		var reservation *DhcpReservation
		for i := range ctx.DHCP.Reservations {
			if ctx.DHCP.Reservations[i].ID == id {
				reservation = &ctx.DHCP.Reservations[i]
				break
			}
		}
		if reservation == nil {
			return nil, NewAppError(404, "NOT_FOUND", "未找到该静态地址分配。")
		}
		action := NewAction(ActDhcpReservationDel, DhcpReservationPayload{Reservation: *reservation})
		return finish(action, "删除静态地址分配 "+reservation.Hostname, reservation.IP+" · "+reservation.Mac, "low")

	case ActPPPoeMTUSet:
		d, err := decodeStrict[pppoeMTUDraft](payload)
		if err != nil {
			return nil, err
		}
		if err := requireKeys(payload, "name", "mtu", "mru"); err != nil {
			return nil, err
		}
		d.Name = strings.TrimSpace(d.Name)
		if !validPPPoeName(d.Name) {
			return nil, validationError("输入参数无效：name。")
		}
		var existing *PPPoeSessionSettings
		for i := range ctx.PPPoeSessions {
			if ctx.PPPoeSessions[i].Name == d.Name {
				item := ctx.PPPoeSessions[i]
				existing = &item
				break
			}
		}
		if existing == nil {
			return nil, Errorf(404, "NOT_FOUND", "未找到 PPPoE 会话 %s。", d.Name)
		}
		if existing.Enabled {
			return nil, Errorf(409, "SESSION_ENABLED", "PPPoE 会话 %s 已启用，请先禁用并确认后再成对修改 MTU/MRU。", d.Name)
		}
		if d.MTU < 576 || d.MTU > 9000 || d.MRU < 576 || d.MRU > 9000 {
			return nil, validationError("MTU/MRU 须在 576–9000 之间。")
		}
		if d.MRU > d.MTU {
			return nil, validationError("MRU 不得大于 MTU。")
		}
		nextMTU, nextMRU := d.MTU, d.MRU
		if intPtrEqual(existing.MTU, &nextMTU) && intPtrEqual(existing.MRU, &nextMRU) {
			return nil, Errorf(409, "NO_CHANGE", "PPPoE 会话 %s 的 MTU/MRU 未变化。", d.Name)
		}
		action := NewAction(ActPPPoeMTUSet, PPPoeMTUSetPayload{Name: d.Name, MTU: d.MTU, MRU: d.MRU})
		return finish(action, "成对设置 PPPoE MTU/MRU "+d.Name, fmt.Sprintf("仅已禁用会话 · MTU %d · MRU %d", d.MTU, d.MRU), "medium")

	case ActPPPoeAuthSet:
		d, err := decodeStrict[pppoeAuthDraft](payload)
		if err != nil {
			return nil, err
		}
		if err := requireKeys(payload, "name", "usernameSecret", "passwordSecret"); err != nil {
			return nil, err
		}
		d.Name = strings.TrimSpace(d.Name)
		if !validPPPoeName(d.Name) {
			return nil, validationError("输入参数无效：name。")
		}
		var existing *PPPoeSessionSettings
		for i := range ctx.PPPoeSessions {
			if ctx.PPPoeSessions[i].Name == d.Name {
				item := ctx.PPPoeSessions[i]
				existing = &item
				break
			}
		}
		if existing == nil {
			return nil, Errorf(404, "NOT_FOUND", "未找到 PPPoE 会话 %s。", d.Name)
		}
		if existing.Enabled {
			return nil, Errorf(409, "SESSION_ENABLED", "PPPoE 会话 %s 已启用；更换认证可能导致断线，请先禁用并确认。", d.Name)
		}
		if !validSecretName(d.UsernameSecret) || !validSecretName(d.PasswordSecret) || d.UsernameSecret == d.PasswordSecret {
			return nil, validationError("用户名与密码须使用两个不同的 Vault 密钥名称。")
		}
		if ctx.HasSecret == nil {
			return nil, NewAppError(503, "VAULT_UNAVAILABLE", "替换认证需要可用的 Vault。")
		}
		for _, ref := range []string{d.UsernameSecret, d.PasswordSecret} {
			ok, err := ctx.HasSecret(ref)
			if err != nil {
				return nil, NewAppError(503, "VAULT_UNAVAILABLE", "无法读取 Vault 密钥引用。")
			}
			if !ok {
				return nil, validationError("Vault 中不存在密钥：%s。", ref)
			}
		}
		out := PPPoeAuthSetPayload{Name: d.Name, UsernameSecret: d.UsernameSecret, PasswordSecret: d.PasswordSecret}
		redacted, err := pppoeAuthSetOps(out, "${SECRET:"+out.UsernameSecret+"}", "${SECRET:"+out.PasswordSecret+"}")
		if err != nil {
			return nil, err
		}
		return &PreparedChange{Kind: ActPPPoeAuthSet, Action: NewAction(ActPPPoeAuthSet, out), Operations: redacted, Risk: "medium", Title: "更换 PPPoE 认证引用 " + out.Name, Summary: "仅已禁用会话 · 轮换 Vault 引用", Diff: strings.Join(pppoeAuthSetDiff(out), "\n")}, nil

	case ActPPPoeSessionDelete:
		if err := requireKeys(payload, "name"); err != nil {
			return nil, err
		}
		if err := strictFields(payload, "name"); err != nil {
			return nil, err
		}
		var d struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(payload, &d); err != nil || !validPPPoeName(strings.TrimSpace(d.Name)) {
			return nil, validationError("输入参数无效：name。")
		}
		name := strings.TrimSpace(d.Name)
		var existing *PPPoeSessionSettings
		for i := range ctx.PPPoeSessions {
			if ctx.PPPoeSessions[i].Name == name {
				item := ctx.PPPoeSessions[i]
				existing = &item
				break
			}
		}
		if existing == nil {
			return nil, Errorf(404, "NOT_FOUND", "未找到 PPPoE 会话 %s。", name)
		}
		if existing.Enabled {
			return nil, Errorf(409, "SESSION_ENABLED", "PPPoE 会话 %s 已启用；请先禁用并确认后再删除。", name)
		}
		action := NewAction(ActPPPoeSessionDelete, PPPoeSessionDeletePayload{Name: name})
		return &PreparedChange{Kind: ActPPPoeSessionDelete, Action: action, Operations: []VyosOp{deleteOp([]string{"interfaces", "pppoe", name})}, Risk: "medium", Title: "删除 PPPoE 会话 " + name, Summary: "仅允许已禁用会话", Diff: "- delete interfaces pppoe " + name}, nil

	case ActPPPoeSessionCreate:
		d, err := decodeStrict[pppoeCreateDraft](payload)
		if err != nil {
			return nil, err
		}
		if err := requireKeys(payload, "name", "sourceInterface", "usernameSecret", "passwordSecret"); err != nil {
			return nil, err
		}
		d.Name = strings.TrimSpace(d.Name)
		if !validPPPoeName(d.Name) {
			return nil, validationError("PPPoE 会话名须为 pppoe 加 1–4 位数字。")
		}
		for _, existing := range ctx.PPPoeSessions {
			if existing.Name == d.Name {
				return nil, Errorf(409, "ALREADY_EXISTS", "PPPoE 会话 %s 已存在。", d.Name)
			}
		}
		d.SourceInterface = strings.TrimSpace(d.SourceInterface)
		if !interfaceNamePattern.MatchString(d.SourceInterface) {
			return nil, validationError("源接口格式无效。")
		}
		foundIface := false
		for _, iface := range ctx.Interfaces {
			if iface.Name == d.SourceInterface {
				foundIface = true
				break
			}
		}
		if !foundIface || strings.HasPrefix(d.SourceInterface, "pppoe") {
			return nil, validationError("源接口不存在或不能是 PPPoE 接口：%s。", d.SourceInterface)
		}
		d.Description = strings.TrimSpace(d.Description)
		if runeLen(d.Description) > 60 || hasControl(d.Description) {
			return nil, validationError("会话说明须为单行、最多 60 个字符。")
		}
		if !validSecretName(d.UsernameSecret) || !validSecretName(d.PasswordSecret) || d.UsernameSecret == d.PasswordSecret {
			return nil, validationError("用户名与密码须使用两个不同的 Vault 密钥（小写字母开头，仅小写字母、数字、下划线）。")
		}
		if ctx.HasSecret == nil {
			return nil, NewAppError(503, "VAULT_UNAVAILABLE", "创建会话需要可用的 Vault。")
		}
		for _, ref := range []string{d.UsernameSecret, d.PasswordSecret} {
			ok, err := ctx.HasSecret(ref)
			if err != nil {
				return nil, NewAppError(503, "VAULT_UNAVAILABLE", "无法读取 Vault 密钥引用。")
			}
			if !ok {
				return nil, validationError("Vault 中不存在密钥：%s。", ref)
			}
		}
		for _, item := range []struct {
			v   *int
			min int
		}{{d.MTU, 576}, {d.MRU, 576}} {
			if item.v != nil && (*item.v < item.min || *item.v > 9000) {
				return nil, validationError("MTU/MRU 须在 576–9000 之间。")
			}
		}
		if d.MTU != nil && d.MRU != nil && *d.MRU > *d.MTU {
			return nil, validationError("MRU 不得大于 MTU。")
		}
		payloadOut := PPPoeSessionCreatePayload{Name: d.Name, Description: d.Description, SourceInterface: d.SourceInterface, UsernameSecret: d.UsernameSecret, PasswordSecret: d.PasswordSecret, MTU: d.MTU, MRU: d.MRU}
		redacted, err := pppoeCreateOps(payloadOut, "${SECRET:"+d.UsernameSecret+"}", "${SECRET:"+d.PasswordSecret+"}")
		if err != nil {
			return nil, err
		}
		// Only redacted placeholder operations are persisted for count/preview;
		// GuardBackend/DirectBackend recompute and resolve secrets at apply time.
		prepared := &PreparedChange{Kind: ActPPPoeSessionCreate, Action: NewAction(ActPPPoeSessionCreate, payloadOut), Operations: redacted, Risk: "medium", Title: "新建 PPPoE 会话 " + d.Name, Summary: "禁用状态 · " + d.SourceInterface, Diff: strings.Join(pppoeCreateDiff(payloadOut), "\n")}
		return prepared, nil

	case ActPPPoeSessionEdit:
		if err := requireKeys(payload, "name", "description", "enabled", "mtu"); err != nil {
			return nil, err
		}
		d, err := decodeStrict[pppoeSessionDraft](payload)
		if err != nil {
			return nil, err
		}
		if err := validatePPPoeSessionDraft(&d); err != nil {
			return nil, err
		}
		var existing *PPPoeSessionSettings
		for i := range ctx.PPPoeSessions {
			if ctx.PPPoeSessions[i].Name == d.Name {
				item := ctx.PPPoeSessions[i]
				existing = &item
				break
			}
		}
		if existing == nil {
			return nil, Errorf(404, "NOT_FOUND", "未找到 PPPoE 会话 %s。", d.Name)
		}
		if d.MTU != nil && existing.MRU != nil && *d.MTU < *existing.MRU {
			return nil, validationError("PPPoE MTU %d 不能小于已配置的 MRU %d；本操作不修改 MRU，请保持 MTU ≥ MRU 或在 VyOS 中调整。", *d.MTU, *existing.MRU)
		}
		if !intPtrEqual(d.MTU, existing.MTU) && existing.Enabled && d.Enabled {
			return nil, validationError("PPPoE 会话 %s 已启用，不支持在线改 MTU（可能导致 MTU/MRU 不一致与持续丢包）；请先在同一变更中禁用再修改。", d.Name)
		}
		next := PPPoeSessionSettings{Name: d.Name, Description: d.Description, Enabled: d.Enabled, MTU: d.MTU, MRU: existing.MRU}
		previous := *existing
		if next.Description == previous.Description && next.Enabled == previous.Enabled && intPtrEqual(next.MTU, previous.MTU) {
			return nil, Errorf(409, "NO_CHANGE", "PPPoE 会话 %s 没有变化。", d.Name)
		}
		if _, err := pppoeSessionOps(next, previous); err != nil {
			return nil, err
		}
		risk := "low"
		changed := make([]string, 0, 3)
		if next.Description != previous.Description {
			changed = append(changed, "说明")
		}
		if !intPtrEqual(next.MTU, previous.MTU) {
			changed = append(changed, "MTU")
			risk = "medium"
		}
		if next.Enabled != previous.Enabled {
			changed = append(changed, "启用状态")
			risk = "high"
		}
		action := NewAction(ActPPPoeSessionEdit, PPPoeSessionEditPayload{Session: next, Previous: previous})
		return finish(action, "更新 PPPoE 会话 "+next.Name, strings.Join(changed, "、"), risk)

	case ActWireGuardPeerAdd:
		d, err := decodeStrict[wireGuardPeerDraft](payload)
		if err != nil {
			return nil, err
		}
		if err := requireKeys(payload, "interface", "name", "publicKey", "allowedIps"); err != nil {
			return nil, err
		}
		if err := validateWireGuardDraft(&d); err != nil {
			return nil, err
		}
		iface, err := requireWireGuardInterface(ctx, d.Interface)
		if err != nil {
			return nil, err
		}
		fields, err := normalizeWireGuardPeerDraft(&d)
		if err != nil {
			return nil, err
		}
		for _, peer := range iface.Peers {
			if peer.Name == d.Name {
				return nil, Errorf(409, "WIREGUARD_PEER_EXISTS", "WireGuard 接口 %s 中已存在对等端 %s。", iface.Name, d.Name)
			}
		}
		for _, peer := range iface.Peers {
			if peer.PublicKey == fields.PublicKey {
				return nil, Errorf(409, "WIREGUARD_KEY_CONFLICT", "该公钥已被接口 %s 中的对等端 %s 使用。", iface.Name, peer.Name)
			}
		}
		peer := WireGuardPeer{
			Name: d.Name, Description: fields.Description, PublicKey: fields.PublicKey,
			PresharedKeyConfigured: false, Endpoint: fields.Endpoint, AllowedIPs: fields.AllowedIPs,
			PersistentKeepalive: fields.PersistentKeepalive, Enabled: true,
			LatestHandshakeAt: nil, RxBytes: nil, TxBytes: nil,
		}
		action := NewAction(ActWireGuardPeerAdd, WireGuardPeerPayload{Interface: iface.Name, Peer: peer})
		summary := fmt.Sprintf("接口 %s · %d 个允许网段", iface.Name, len(peer.AllowedIPs))
		if peer.Endpoint != nil && *peer.Endpoint != "" {
			summary += " · " + *peer.Endpoint
		}
		return finish(action, "添加 WireGuard 对等端 "+peer.Name, summary, "medium")

	case ActWireGuardPeerEdit:
		d, err := decodeStrict[wireGuardPeerDraft](payload)
		if err != nil {
			return nil, err
		}
		if err := requireKeys(payload, "interface", "name", "publicKey", "allowedIps"); err != nil {
			return nil, err
		}
		if err := validateWireGuardDraft(&d); err != nil {
			return nil, err
		}
		iface, err := requireWireGuardInterface(ctx, d.Interface)
		if err != nil {
			return nil, err
		}
		var existing *WireGuardPeer
		for i := range iface.Peers {
			if iface.Peers[i].Name == d.Name {
				existing = &iface.Peers[i]
				break
			}
		}
		if existing == nil {
			return nil, Errorf(404, "NOT_FOUND", "未找到 WireGuard 对等端 %s。", d.Name)
		}
		fields, err := normalizeWireGuardPeerDraft(&d)
		if err != nil {
			return nil, err
		}
		for _, peer := range iface.Peers {
			if peer.Name != existing.Name && peer.PublicKey == fields.PublicKey {
				return nil, Errorf(409, "WIREGUARD_KEY_CONFLICT", "该公钥已被接口 %s 中的对等端 %s 使用。", iface.Name, peer.Name)
			}
		}
		peer := WireGuardPeer{
			Name: existing.Name, Description: fields.Description, PublicKey: fields.PublicKey,
			PresharedKeyConfigured: existing.PresharedKeyConfigured, Endpoint: fields.Endpoint,
			AllowedIPs: fields.AllowedIPs, PersistentKeepalive: fields.PersistentKeepalive,
			Enabled: existing.Enabled, LatestHandshakeAt: existing.LatestHandshakeAt,
			RxBytes: existing.RxBytes, TxBytes: existing.TxBytes,
		}
		if peer.Description == existing.Description &&
			peer.PublicKey == existing.PublicKey &&
			strDeref(peer.Endpoint) == strDeref(existing.Endpoint) &&
			intPtrEqual(peer.PersistentKeepalive, existing.PersistentKeepalive) &&
			sameAllowedIPs(peer.AllowedIPs, existing.AllowedIPs) &&
			ptrStrEqual(peer.Endpoint, existing.Endpoint) {
			return nil, Errorf(409, "NO_CHANGE", "WireGuard 对等端 %s 的配置没有变化。", existing.Name)
		}
		action := NewAction(ActWireGuardPeerEdit, WireGuardPeerEditPayload{Interface: iface.Name, Peer: peer, Previous: *existing})
		summary := fmt.Sprintf("接口 %s · %d 个允许网段", iface.Name, len(peer.AllowedIPs))
		if existing.PresharedKeyConfigured {
			summary += " · 保留预共享密钥"
		}
		return finish(action, "修改 WireGuard 对等端 "+peer.Name, summary, "medium")

	case ActWireGuardPeerDelete:
		if err := requireKeys(payload, "interface", "name"); err != nil {
			return nil, err
		}
		if err := strictFields(payload, "interface", "name"); err != nil {
			return nil, err
		}
		var d struct {
			Interface string `json:"interface"`
			Name      string `json:"name"`
		}
		if err := json.Unmarshal(payload, &d); err != nil {
			return nil, validationError("输入参数无效。")
		}
		d.Interface = strings.TrimSpace(d.Interface)
		d.Name = strings.TrimSpace(d.Name)
		if d.Interface == "" || runeLen(d.Interface) > 64 || !wgIfacePattern.MatchString(d.Interface) {
			return nil, validationError("接口名称格式无效")
		}
		if d.Name == "" {
			return nil, validationError("请输入对等端名称")
		}
		if runeLen(d.Name) > 32 || !peerNamePattern.MatchString(d.Name) {
			return nil, validationError("对等端名称须以字母开头，仅可包含字母、数字、下划线和连字符")
		}
		iface, err := requireWireGuardInterface(ctx, d.Interface)
		if err != nil {
			return nil, err
		}
		var existing *WireGuardPeer
		for i := range iface.Peers {
			if iface.Peers[i].Name == d.Name {
				existing = &iface.Peers[i]
				break
			}
		}
		if existing == nil {
			return nil, Errorf(404, "NOT_FOUND", "未找到 WireGuard 对等端 %s。", d.Name)
		}
		action := NewAction(ActWireGuardPeerDelete, WireGuardPeerPayload{Interface: iface.Name, Peer: *existing})
		summary := fmt.Sprintf("接口 %s · 将断开该对等端并移除其配置", iface.Name)
		if existing.PresharedKeyConfigured {
			summary += "（含预共享密钥）"
		}
		return finish(action, "删除 WireGuard 对等端 "+existing.Name, summary, "high")

	case ActDhcpPoolUpsert:
		return prepareDhcpPoolUpsert(ctx, payload)
	case ActDhcpPoolDelete:
		return prepareDhcpPoolDelete(ctx, payload)
	case ActDnsHostMappingUpsert:
		return prepareDnsHostMappingUpsert(ctx, payload)
	case ActDnsHostMappingDelete:
		return prepareDnsHostMappingDelete(ctx, payload)
	case ActFirewallRuleSwap:
		return prepareFirewallRuleSwap(ctx, payload)
	case ActNatPortForwardWizard:
		return prepareNatPortForwardWizard(ctx, payload, now)
	case ActPPPoeDistanceSet:
		return preparePPPoeDistanceSet(ctx, payload)
	case ActWanLoadBalancingUpsert:
		return prepareWanLoadBalancingUpsert(ctx, payload)
	case ActWanLoadBalancingDelete:
		return prepareWanLoadBalancingDelete(ctx, payload)

	default:
		return nil, Errorf(400, "UNSUPPORTED_CHANGE", "不支持的变更类型：%s", typ)
	}
}

func rulesOf(state *FirewallChainState) []FirewallRule {
	if state == nil {
		return nil
	}
	return state.Rules
}

func (r *ReservedIDs) firewall(chain string) []int {
	if r == nil {
		return nil
	}
	return r.FirewallRules[chain]
}

func (r *ReservedIDs) firewallForFamily(chain, family string) []int {
	if normalizeFirewallFamily(family) != FirewallFamilyIPv6 {
		return r.firewall(chain)
	}
	if r == nil {
		return nil
	}
	return r.FirewallRules["ipv6:"+chain]
}

func (r *ReservedIDs) natIDs() []int {
	if r == nil {
		return nil
	}
	return r.NatRuleIDs
}

func (r *ReservedIDs) routeDestinations() []string {
	if r == nil {
		return nil
	}
	return r.RouteDestinations
}

type toggleDraft struct {
	Chain   string `json:"chain"`
	ID      int    `json:"id"`
	Enabled bool   `json:"enabled"`
	Family  string `json:"family,omitempty"`
}

func decodeToggleDraft(raw json.RawMessage, withEnabled bool) (*toggleDraft, error) {
	keys := []string{"chain", "id"}
	if withEnabled {
		keys = append(keys, "enabled")
	}
	if err := requireKeys(raw, keys...); err != nil {
		return nil, err
	}
	if err := strictFieldsWithOptional(raw, []string{"family"}, keys...); err != nil {
		return nil, err
	}
	var d toggleDraft
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, validationError("输入参数无效。")
	}
	if d.ID < 1 || d.ID > 999999 {
		return nil, validationError("输入参数无效：id。")
	}
	d.Family = normalizeFirewallFamily(d.Family)
	if d.Family == "" {
		return nil, validationError("输入参数无效：family。")
	}
	return &d, nil
}

func decodeClientIDPayload(raw json.RawMessage) (string, error) {
	if err := requireKeys(raw, "clientId"); err != nil {
		return "", err
	}
	if err := strictFields(raw, "clientId"); err != nil {
		return "", err
	}
	var d struct {
		ClientID string `json:"clientId"`
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		return "", validationError("输入参数无效。")
	}
	id := strings.TrimSpace(d.ClientID)
	if id == "" || runeLen(id) > 80 {
		return "", validationError("输入参数无效：clientId。")
	}
	return id, nil
}

// strictFields rejects unknown and missing fields for small ad-hoc payloads.
func strictFields(raw json.RawMessage, allowed ...string) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return validationError("输入参数无效。")
	}
	set := make(map[string]bool, len(allowed))
	for _, key := range allowed {
		set[key] = true
		if _, ok := m[key]; !ok {
			return validationError("输入参数无效：缺少字段 %s。", key)
		}
	}
	for key := range m {
		if !set[key] {
			return validationError("输入参数无效。")
		}
	}
	return nil
}

func strictFieldsWithOptional(raw json.RawMessage, optional []string, required ...string) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return validationError("输入参数无效。")
	}
	set := make(map[string]bool, len(required)+len(optional))
	for _, key := range required {
		set[key] = true
		if _, ok := m[key]; !ok {
			return validationError("输入参数无效：缺少字段 %s。", key)
		}
	}
	for _, key := range optional {
		set[key] = true
	}
	for key := range m {
		if !set[key] {
			return validationError("输入参数无效。")
		}
	}
	return nil
}

type reservationDraft struct {
	Hostname    string `json:"hostname"`
	IP          string `json:"ip"`
	Mac         string `json:"mac"`
	NetworkName string `json:"networkName"`
	Subnet      string `json:"subnet"`
}

type reservationUpdateDraft struct {
	ID string `json:"id"`
	reservationDraft
}

func validateReservationDraft(ctx *PrepareContext, d *reservationDraft, excludeID string) (*DhcpPool, string, error) {
	d.Hostname = strings.TrimSpace(d.Hostname)
	d.IP = strings.TrimSpace(d.IP)
	d.Mac = strings.TrimSpace(d.Mac)
	d.NetworkName = strings.TrimSpace(d.NetworkName)
	d.Subnet = strings.TrimSpace(d.Subnet)
	if d.Hostname == "" {
		return nil, "", validationError("请输入主机名")
	}
	if runeLen(d.Hostname) > 32 {
		return nil, "", validationError("主机名不能超过 32 个字符")
	}
	if !dhcpHostnamePattern.MatchString(d.Hostname) {
		return nil, "", validationError("主机名只能包含字母、数字和连字符")
	}
	if d.IP == "" {
		return nil, "", validationError("请输入 IP 地址")
	}
	if d.Mac == "" {
		return nil, "", validationError("请输入 MAC 地址")
	}
	if d.NetworkName == "" || runeLen(d.NetworkName) > 64 {
		return nil, "", validationError("输入参数无效：networkName。")
	}
	if d.Subnet == "" || runeLen(d.Subnet) > 32 {
		return nil, "", validationError("输入参数无效：subnet。")
	}
	if !isValidIpv4(d.IP) {
		return nil, "", validationError("IP 地址格式无效。")
	}
	mac, ok := normalizeMac(d.Mac)
	if !ok {
		return nil, "", validationError("MAC 地址格式无效（示例：A8:60:B6:1C:4E:21）。")
	}
	var pool *DhcpPool
	for i := range ctx.DHCP.Pools {
		p := &ctx.DHCP.Pools[i]
		if p.NetworkName == d.NetworkName && p.Subnet == d.Subnet {
			pool = p
			break
		}
	}
	if pool == nil {
		return nil, "", validationError("所选 DHCP 地址池不存在。")
	}
	parsed, valid := parseIpv4Cidr(pool.Subnet)
	if !valid {
		return nil, "", validationError("所选 DHCP 地址池不存在。")
	}
	if !ipv4InCidr(d.IP, pool.Subnet) || d.IP == pool.Gateway ||
		d.IP == intToIpv4(parsed.network) || d.IP == intToIpv4(parsed.broadcast) {
		return nil, "", validationError("IP 地址必须是 %s 内可分配的主机地址，且不能是网关。", pool.Subnet)
	}
	for _, item := range ctx.DHCP.Reservations {
		if excludeID != "" && item.ID == excludeID {
			continue
		}
		if item.IP == d.IP {
			return nil, "", Errorf(409, "IP_RESERVED", "%s 已被其他静态分配占用。", d.IP)
		}
	}
	for _, item := range ctx.DHCP.Reservations {
		if excludeID != "" && item.ID == excludeID {
			continue
		}
		itemMac, valid := normalizeMac(item.Mac)
		if valid && itemMac == mac {
			return nil, "", Errorf(409, "MAC_RESERVED", "MAC 地址 %s 已存在静态分配。", mac)
		}
	}
	for _, item := range ctx.DHCP.Reservations {
		if excludeID != "" && item.ID == excludeID {
			continue
		}
		if strings.EqualFold(item.ID, d.Hostname) || strings.EqualFold(item.Hostname, d.Hostname) {
			return nil, "", Errorf(409, "HOSTNAME_RESERVED", "主机名 %s 已存在静态分配，请使用其他名称。", d.Hostname)
		}
	}
	for _, lease := range ctx.DHCP.Leases {
		if lease.IP != d.IP || lease.Status != "active" {
			continue
		}
		leaseMac, valid := normalizeMac(lease.Mac)
		if !valid || leaseMac != mac {
			return nil, "", Errorf(409, "LEASE_CONFLICT", "%s 当前正被 %s 使用，请先释放或选择其他地址。", d.IP, lease.Hostname)
		}
	}
	return pool, mac, nil
}

func validateRouteDraft(d *routeDraft) error {
	d.Destination = strings.TrimSpace(d.Destination)
	if d.Destination == "" {
		return validationError("请输入目标网段")
	}
	d.NextHop = strings.TrimSpace(d.NextHop)
	if d.NextHop == "" {
		return validationError("请输入下一跳地址")
	}
	if d.Description != nil {
		trimmed := strings.TrimSpace(*d.Description)
		if runeLen(trimmed) > 60 {
			return validationError("描述不能超过 60 个字符")
		}
		if hasControl(trimmed) {
			return validationError("描述不能包含控制字符")
		}
		d.Description = &trimmed
	}
	return nil
}

func ptrStrEqual(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func intPtrEqual(a, b *int) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}
