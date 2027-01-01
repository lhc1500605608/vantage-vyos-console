package changes

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var (
	dhcpNetworkNamePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,47}$`)
	dnsHostNamePattern     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
)

// ── Payloads ────────────────────────────────────────────────────────────────

type DhcpPoolUpsertPayload struct {
	Pool     DhcpPool  `json:"pool"`
	Previous *DhcpPool `json:"previous,omitempty"`
}

type DhcpPoolDeletePayload struct {
	Pool                DhcpPool `json:"pool"`
	DeleteSharedNetwork bool     `json:"deleteSharedNetwork"`
	DeleteDhcpService   bool     `json:"deleteDhcpService,omitempty"`
}

type DnsHostMappingUpsertPayload struct {
	Mapping  StaticHostMapping  `json:"mapping"`
	Previous *StaticHostMapping `json:"previous,omitempty"`
}

type DnsHostMappingDeletePayload struct {
	Mapping StaticHostMapping `json:"mapping"`
}

type FirewallRuleSwapPayload struct {
	Chain    string       `json:"chain"`
	Family   string       `json:"family"`
	FirstID  int          `json:"firstId"`
	SecondID int          `json:"secondId"`
	NewFirst FirewallRule `json:"newFirst"`
	NewSec   FirewallRule `json:"newSecond"`
}

type HairpinSnatSpec struct {
	RuleID          int    `json:"ruleId"`
	LanInterface    string `json:"lanInterface"`
	LanCidr         string `json:"lanCidr"`
	InternalAddress string `json:"internalAddress"`
	InternalPort    int    `json:"internalPort"`
	Protocol        string `json:"protocol"`
	Description     string `json:"description"`
}

type HairpinDnatSpec struct {
	RuleID          int     `json:"ruleId"`
	LanInterface    string  `json:"lanInterface"`
	WanAddress      *string `json:"wanAddress,omitempty"`
	ExternalPort    int     `json:"externalPort"`
	InternalAddress string  `json:"internalAddress"`
	InternalPort    int     `json:"internalPort"`
	Protocol        string  `json:"protocol"`
	Description     string  `json:"description"`
}

type NatPortForwardWizardPayload struct {
	Rule         NatRule             `json:"rule"`
	FirewallRule *ActionFirewallRule `json:"firewallRule,omitempty"`
	HairpinDnat  *HairpinDnatSpec    `json:"hairpinDnat,omitempty"`
	HairpinSnat  *HairpinSnatSpec    `json:"hairpinSnat,omitempty"`
}

// ── Drafts & PrepareChange handlers ─────────────────────────────────────────

type dhcpPoolDraft struct {
	NetworkName      string   `json:"networkName"`
	Subnet           string   `json:"subnet"`
	RangeStart       string   `json:"rangeStart"`
	RangeEnd         string   `json:"rangeEnd"`
	Gateway          string   `json:"gateway"`
	DNSServers       []string `json:"dnsServers"`
	LeaseTimeSeconds int      `json:"leaseTimeSeconds"`
}

type dhcpPoolDeleteDraft struct {
	NetworkName string `json:"networkName"`
	Subnet      string `json:"subnet"`
}

type dnsHostMappingDraft struct {
	Hostname string   `json:"hostname"`
	IP       string   `json:"ip"`
	Aliases  []string `json:"aliases,omitempty"`
}

type dnsHostMappingDeleteDraft struct {
	Hostname string `json:"hostname"`
}

type firewallSwapDraft struct {
	Chain    string `json:"chain"`
	Family   string `json:"family,omitempty"`
	FirstID  int    `json:"firstId"`
	SecondID int    `json:"secondId"`
}

type natWizardDraft struct {
	Description      string  `json:"description"`
	Protocol         string  `json:"protocol"`
	InboundInterface string  `json:"inboundInterface"`
	ExternalPort     int     `json:"externalPort"`
	InternalAddress  string  `json:"internalAddress"`
	InternalPort     int     `json:"internalPort"`
	SourceCidr       *string `json:"sourceCidr,omitempty"`
	AutoFirewall     bool    `json:"autoFirewall"`
	HairpinNat       bool    `json:"hairpinNat"`
	LanInterface     *string `json:"lanInterface,omitempty"`
	LanCidr          *string `json:"lanCidr,omitempty"`
	WanAddress       *string `json:"wanAddress,omitempty"`
}

func prepareDhcpPoolUpsert(ctx *PrepareContext, payload json.RawMessage) (*PreparedChange, error) {
	d, err := decodeStrict[dhcpPoolDraft](payload)
	if err != nil {
		return nil, err
	}
	d.NetworkName = strings.TrimSpace(d.NetworkName)
	d.Subnet = strings.TrimSpace(d.Subnet)
	d.RangeStart = strings.TrimSpace(d.RangeStart)
	d.RangeEnd = strings.TrimSpace(d.RangeEnd)
	d.Gateway = strings.TrimSpace(d.Gateway)

	if !dhcpNetworkNamePattern.MatchString(d.NetworkName) {
		return nil, validationError("地址池网络名称须以字母开头，仅含字母、数字、下划线或连字符（1–48 字符）。")
	}
	normSubnet, ok := normalizeIpv4Cidr(d.Subnet)
	if !ok {
		return nil, validationError("子网 CIDR 格式无效（示例：192.168.10.0/24）。")
	}
	parsedCidr, valid := parseIpv4Cidr(normSubnet)
	if !valid || parsedCidr.prefix > 30 {
		return nil, validationError("DHCP 子网掩码须不大于 /30。")
	}
	if !isValidIpv4(d.RangeStart) || !isValidIpv4(d.RangeEnd) {
		return nil, validationError("请输入有效的起始与结束 IPv4 地址。")
	}
	startNum, _ := ipv4ToInt(d.RangeStart)
	endNum, _ := ipv4ToInt(d.RangeEnd)
	if startNum > endNum {
		return nil, validationError("地址池起始 IP 不能大于结束 IP。")
	}
	if !ipv4InCidr(d.RangeStart, normSubnet) || !ipv4InCidr(d.RangeEnd, normSubnet) ||
		d.RangeStart == intToIpv4(parsedCidr.network) || d.RangeEnd == intToIpv4(parsedCidr.broadcast) {
		return nil, validationError("起止地址必须位于子网 %s 的可用主机范围内。", normSubnet)
	}
	if !isValidIpv4(d.Gateway) || !ipv4InCidr(d.Gateway, normSubnet) {
		return nil, validationError("默认网关必须是位于子网 %s 内的有效 IPv4 地址。", normSubnet)
	}
	if d.LeaseTimeSeconds == 0 {
		d.LeaseTimeSeconds = 86400
	}
	if d.LeaseTimeSeconds < 60 || d.LeaseTimeSeconds > 2_592_000 {
		return nil, validationError("租期范围须在 60 秒至 30 天（2592000 秒）之间。")
	}
	dnsClean := make([]string, 0, len(d.DNSServers))
	seenDNS := map[string]bool{}
	for _, raw := range d.DNSServers {
		ip := strings.TrimSpace(raw)
		if ip == "" {
			continue
		}
		if !isValidIpv4(ip) {
			return nil, validationError("DNS 服务器 %s 不是有效的 IPv4 地址。", ip)
		}
		if !seenDNS[ip] {
			seenDNS[ip] = true
			dnsClean = append(dnsClean, ip)
		}
	}
	if len(dnsClean) > 4 {
		return nil, validationError("单个地址池最多配置 4 个 DNS 服务器。")
	}

	var existing *DhcpPool
	usedSubnetIDs := map[int]bool{}
	for i := range ctx.DHCP.Pools {
		p := &ctx.DHCP.Pools[i]
		if p.SubnetID != nil && *p.SubnetID > 0 {
			usedSubnetIDs[*p.SubnetID] = true
		}
		if p.NetworkName == d.NetworkName && p.Subnet == normSubnet {
			cp := *p
			existing = &cp
		} else if p.Subnet == normSubnet {
			return nil, Errorf(409, "SUBNET_CONFLICT", "子网 %s 已存在于共享网络 %s 中。", normSubnet, p.NetworkName)
		}
	}

	var subnetID int
	rangeName := "0"
	if existing != nil {
		if existing.SubnetID != nil && *existing.SubnetID > 0 {
			subnetID = *existing.SubnetID
		}
		if existing.RangeName != "" {
			rangeName = existing.RangeName
		}
	}
	if subnetID == 0 {
		for candidate := 1; candidate <= 4096; candidate++ {
			if !usedSubnetIDs[candidate] {
				subnetID = candidate
				break
			}
		}
	}

	nextPool := DhcpPool{
		ID:               d.NetworkName + "-" + normSubnet,
		NetworkName:      d.NetworkName,
		Subnet:           normSubnet,
		SubnetID:         &subnetID,
		RangeName:        rangeName,
		RangeStart:       d.RangeStart,
		RangeEnd:         d.RangeEnd,
		Gateway:          d.Gateway,
		DNSServers:       dnsClean,
		LeaseTimeSeconds: d.LeaseTimeSeconds,
	}
	action := NewAction(ActDhcpPoolUpsert, DhcpPoolUpsertPayload{Pool: nextPool, Previous: existing})
	verb := "新建"
	if existing != nil {
		verb = "更新"
	}
	return finish(
		action,
		fmt.Sprintf("%s DHCP 地址池 %s (%s)", verb, d.NetworkName, normSubnet),
		fmt.Sprintf("分配范围 %s – %s · 网关 %s · 租期 %ds", d.RangeStart, d.RangeEnd, d.Gateway, d.LeaseTimeSeconds),
		"medium",
	)
}

func prepareDhcpPoolDelete(ctx *PrepareContext, payload json.RawMessage) (*PreparedChange, error) {
	d, err := decodeStrict[dhcpPoolDeleteDraft](payload)
	if err != nil {
		return nil, err
	}
	d.NetworkName = strings.TrimSpace(d.NetworkName)
	d.Subnet = strings.TrimSpace(d.Subnet)
	var target *DhcpPool
	sameNetCount := 0
	for i := range ctx.DHCP.Pools {
		p := &ctx.DHCP.Pools[i]
		if p.NetworkName == d.NetworkName {
			sameNetCount++
			if p.Subnet == d.Subnet {
				cp := *p
				target = &cp
			}
		}
	}
	if target == nil {
		return nil, Errorf(404, "NOT_FOUND", "未找到 DHCP 地址池 %s (%s)。", d.NetworkName, d.Subnet)
	}
	for _, r := range ctx.DHCP.Reservations {
		if r.NetworkName == d.NetworkName && r.Subnet == d.Subnet {
			return nil, Errorf(409, "POOL_HAS_RESERVATIONS", "该地址池下仍存在静态地址分配（如 %s），请先清理后再删除地址池。", r.Hostname)
		}
	}
	action := NewAction(ActDhcpPoolDelete, DhcpPoolDeletePayload{
		Pool:                *target,
		DeleteSharedNetwork: sameNetCount <= 1,
		DeleteDhcpService:   len(ctx.DHCP.Pools) <= 1,
	})
	return finish(
		action,
		fmt.Sprintf("删除 DHCP 地址池 %s (%s)", target.NetworkName, target.Subnet),
		fmt.Sprintf("移除子网 %s 的动态地址分配服务", target.Subnet),
		"medium",
	)
}

func prepareDnsHostMappingUpsert(ctx *PrepareContext, payload json.RawMessage) (*PreparedChange, error) {
	d, err := decodeStrict[dnsHostMappingDraft](payload)
	if err != nil {
		return nil, err
	}
	d.Hostname = strings.ToLower(strings.TrimSpace(d.Hostname))
	d.IP = strings.TrimSpace(d.IP)
	if d.Hostname == "" || runeLen(d.Hostname) > 128 || !dnsHostNamePattern.MatchString(d.Hostname) {
		return nil, validationError("请输入有效的主机名或域名（示例：nas.lan 或 router.home）。")
	}
	if !isValidIpv4(d.IP) && ipFamily(d.IP) != 6 {
		return nil, validationError("请输入有效的 IPv4 或 IPv6 地址。")
	}
	aliases := make([]string, 0, len(d.Aliases))
	seenAlias := map[string]bool{d.Hostname: true}
	for _, raw := range d.Aliases {
		a := strings.ToLower(strings.TrimSpace(raw))
		if a == "" {
			continue
		}
		if runeLen(a) > 128 || !dnsHostNamePattern.MatchString(a) {
			return nil, validationError("别名 %s 格式无效。", a)
		}
		if !seenAlias[a] {
			seenAlias[a] = true
			aliases = append(aliases, a)
		}
	}
	if len(aliases) > 8 {
		return nil, validationError("单条主机映射最多配置 8 个别名。")
	}
	var prev *StaticHostMapping
	for i := range ctx.DHCP.HostMappings {
		if strings.EqualFold(ctx.DHCP.HostMappings[i].Hostname, d.Hostname) {
			cp := ctx.DHCP.HostMappings[i]
			prev = &cp
			break
		}
	}
	next := StaticHostMapping{Hostname: d.Hostname, IP: d.IP, Aliases: aliases}
	action := NewAction(ActDnsHostMappingUpsert, DnsHostMappingUpsertPayload{Mapping: next, Previous: prev})
	verb := "添加"
	if prev != nil {
		verb = "更新"
	}
	return finish(
		action,
		fmt.Sprintf("%s静态 DNS 映射 %s", verb, d.Hostname),
		fmt.Sprintf("%s → %s", d.Hostname, d.IP),
		"low",
	)
}

func prepareDnsHostMappingDelete(ctx *PrepareContext, payload json.RawMessage) (*PreparedChange, error) {
	d, err := decodeStrict[dnsHostMappingDeleteDraft](payload)
	if err != nil {
		return nil, err
	}
	host := strings.ToLower(strings.TrimSpace(d.Hostname))
	var target *StaticHostMapping
	for i := range ctx.DHCP.HostMappings {
		if strings.EqualFold(ctx.DHCP.HostMappings[i].Hostname, host) {
			cp := ctx.DHCP.HostMappings[i]
			target = &cp
			break
		}
	}
	if target == nil {
		return nil, Errorf(404, "NOT_FOUND", "未找到静态 DNS 映射 %s。", host)
	}
	action := NewAction(ActDnsHostMappingDelete, DnsHostMappingDeletePayload{Mapping: *target})
	return finish(
		action,
		fmt.Sprintf("删除静态 DNS 映射 %s", target.Hostname),
		fmt.Sprintf("移除 %s → %s", target.Hostname, target.IP),
		"low",
	)
}

func prepareFirewallRuleSwap(ctx *PrepareContext, payload json.RawMessage) (*PreparedChange, error) {
	d, err := decodeStrict[firewallSwapDraft](payload)
	if err != nil {
		return nil, err
	}
	if !validChain(d.Chain) {
		return nil, validationError("无效的防火墙规则链。")
	}
	family := normalizeFirewallFamily(d.Family)
	if family == "" {
		return nil, validationError("无效的防火墙地址族。")
	}
	if d.FirstID <= 0 || d.SecondID <= 0 || d.FirstID == d.SecondID {
		return nil, validationError("请选择两条不同的防火墙规则进行优先级交换。")
	}
	first, err := findRule(ctx, d.Chain, d.FirstID, family)
	if err != nil {
		return nil, err
	}
	second, err := findRule(ctx, d.Chain, d.SecondID, family)
	if err != nil {
		return nil, err
	}
	for _, r := range []*FirewallRule{first, second} {
		if err := assertNotManaged(r, "重排"); err != nil {
			return nil, err
		}
		if err := assertWritableRule(r, "重排", family); err != nil {
			return nil, err
		}
	}
	newFirst := *second
	newFirst.ID = first.ID
	newFirst.Family = family
	newSec := *first
	newSec.ID = second.ID
	newSec.Family = family
	action := NewAction(ActFirewallRuleSwap, FirewallRuleSwapPayload{
		Chain:    d.Chain,
		Family:   family,
		FirstID:  first.ID,
		SecondID: second.ID,
		NewFirst: newFirst,
		NewSec:   newSec,
	})
	return finish(
		action,
		fmt.Sprintf("调整%s规则顺序 #%d ↔ #%d", ChainLabels[d.Chain], first.ID, second.ID),
		fmt.Sprintf("交换“%s”与“%s”的匹配优先级", first.Description, second.Description),
		"medium",
	)
}

func prepareNatPortForwardWizard(ctx *PrepareContext, payload json.RawMessage, now int64) (*PreparedChange, error) {
	d, err := decodeStrict[natWizardDraft](payload)
	if err != nil {
		return nil, err
	}
	description, err := validateDescription(d.Description)
	if err != nil {
		return nil, err
	}
	d.Description = description
	if d.Protocol != "tcp" && d.Protocol != "udp" && d.Protocol != "tcp_udp" {
		return nil, validationError("协议仅支持 tcp、udp 或 tcp_udp。")
	}
	d.InboundInterface = strings.TrimSpace(d.InboundInterface)
	if d.InboundInterface == "" || runeLen(d.InboundInterface) > 24 {
		return nil, validationError("请选择有效的入站接口。")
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
	d.InternalAddress = strings.TrimSpace(d.InternalAddress)
	if !isValidIpv4(d.InternalAddress) {
		return nil, validationError("内部目标地址必须是有效的 IPv4 地址。")
	}
	if d.ExternalPort < 1 || d.ExternalPort > 65535 || d.InternalPort < 1 || d.InternalPort > 65535 {
		return nil, validationError("端口范围为 1–65535。")
	}
	var sourceCidr *string
	if d.SourceCidr != nil && strings.TrimSpace(*d.SourceCidr) != "" {
		norm, ok := normalizeIpv4Cidr(strings.TrimSpace(*d.SourceCidr))
		if !ok {
			return nil, validationError("来源限制网段必须是有效的 IPv4 CIDR。")
		}
		sourceCidr = &norm
	}
	for _, rule := range ctx.NatRules {
		if !rule.Enabled || rule.ExternalPort != d.ExternalPort {
			continue
		}
		if rule.Protocol == d.Protocol || rule.Protocol == "tcp_udp" || d.Protocol == "tcp_udp" {
			return nil, Errorf(409, "PORT_CONFLICT", "外部端口 %d/%s 与现有规则 #%d 冲突。", d.ExternalPort, strings.ToUpper(d.Protocol), rule.ID)
		}
	}

	dnatID, err := nextNatID(ctx.NatRules, ctx.Reserved.natIDs())
	if err != nil {
		return nil, err
	}
	natRule := NatRule{
		ID:               dnatID,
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

	wizPayload := NatPortForwardWizardPayload{Rule: natRule}
	extras := []string{}

	if d.AutoFirewall {
		fwdState := ctx.Firewall[ChainForward]
		var existingRules []FirewallRule
		if fwdState != nil {
			existingRules = fwdState.Rules
		}
		fwID, fwErr := nextRuleID(existingRules, ctx.Reserved.firewall(ChainForward))
		if fwErr != nil {
			return nil, fwErr
		}
		proto := d.Protocol
		dstIP := d.InternalAddress
		dstPort := strconv.Itoa(d.InternalPort)
		fwDesc := truncateRunes(fmt.Sprintf("[VP:dnat:%d] %s", dnatID, d.Description), 60)
		wizPayload.FirewallRule = &ActionFirewallRule{
			Chain: ChainForward,
			FirewallRule: FirewallRule{
				ID:              fwID,
				Family:          FirewallFamilyIPv4,
				Description:     fwDesc,
				Action:          "accept",
				Protocol:        &proto,
				Source:          sourceCidr,
				Destination:     &dstIP,
				DestinationPort: &dstPort,
				Enabled:         true,
				CreatedAt:       Ptr(now),
			},
		}
		extras = append(extras, fmt.Sprintf("联动转发放行 #%d", fwID))
	}

	if d.HairpinNat {
		lanIface := strings.TrimSpace(strDeref(d.LanInterface))
		lanCidrRaw := strings.TrimSpace(strDeref(d.LanCidr))
		if lanIface == "" {
			return nil, validationError("启用 Hairpin NAT 时请选择内网接口。")
		}
		lanFound := false
		for _, iface := range ctx.Interfaces {
			if iface.Name == lanIface {
				lanFound = true
				break
			}
		}
		if !lanFound {
			return nil, validationError("内网接口 %s 不存在。", lanIface)
		}
		normLanCidr, ok := normalizeIpv4Cidr(lanCidrRaw)
		if !ok {
			return nil, validationError("启用 Hairpin NAT 时请输入有效的内网网段 CIDR（示例：192.168.10.0/24）。")
		}
		var wanAddr *string
		if d.WanAddress != nil && strings.TrimSpace(*d.WanAddress) != "" {
			w := strings.TrimSpace(*d.WanAddress)
			if !isValidIpv4(w) {
				return nil, validationError("Hairpin 公网/WAN 目标 IP 必须是有效的 IPv4 地址。")
			}
			wanAddr = &w
		}
		// Allocate next DNAT ID after dnatID and a collision-safe SNAT ID.
		tempNats := append(append([]NatRule{}, ctx.NatRules...), natRule)
		hairpinDnatID, hErr := nextNatID(tempNats, ctx.Reserved.natIDs())
		if hErr != nil {
			return nil, hErr
		}
		hairpinSnatID, sErr := nextSourceNatRuleID(ctx.SourceNatRules, 9000)
		if sErr != nil {
			return nil, sErr
		}
		hairpinDesc := truncateRunes(fmt.Sprintf("[VP:dnat:%d] Hairpin · %s", dnatID, d.Description), 60)
		wizPayload.HairpinDnat = &HairpinDnatSpec{
			RuleID:          hairpinDnatID,
			LanInterface:    lanIface,
			WanAddress:      wanAddr,
			ExternalPort:    d.ExternalPort,
			InternalAddress: d.InternalAddress,
			InternalPort:    d.InternalPort,
			Protocol:        d.Protocol,
			Description:     hairpinDesc,
		}
		wizPayload.HairpinSnat = &HairpinSnatSpec{
			RuleID:          hairpinSnatID,
			LanInterface:    lanIface,
			LanCidr:         normLanCidr,
			InternalAddress: d.InternalAddress,
			InternalPort:    d.InternalPort,
			Protocol:        d.Protocol,
			Description:     hairpinDesc,
		}
		extras = append(extras, fmt.Sprintf("Hairpin 回流 #%d/#%d", hairpinDnatID, hairpinSnatID))
	}

	summary := fmt.Sprintf("%s :%d/%s → %s:%d", d.InboundInterface, d.ExternalPort, strings.ToUpper(d.Protocol), d.InternalAddress, d.InternalPort)
	if len(extras) > 0 {
		summary += "（" + strings.Join(extras, " + ") + "）"
	}
	action := NewAction(ActNatPortForwardWizard, wizPayload)
	return finish(action, fmt.Sprintf("端口转发向导 #%d · %s", dnatID, d.Description), summary, "low")
}

// ── VyOS Operations & Diffs ─────────────────────────────────────────────────

func dhcpPoolUpsertOps(p DhcpPoolUpsertPayload) []VyosOp {
	pool := p.Pool
	base := []string{"service", "dhcp-server", "shared-network-name", pool.NetworkName, "subnet", pool.Subnet}
	rangeName := pool.RangeName
	if rangeName == "" {
		rangeName = "0"
	}
	var ops []VyosOp
	if pool.SubnetID != nil && *pool.SubnetID > 0 {
		ops = append(ops, setOp(appendCopy(base, "subnet-id"), strconv.Itoa(*pool.SubnetID)))
	}
	ops = append(ops,
		setOp(appendCopy(base, "lease"), strconv.Itoa(pool.LeaseTimeSeconds)),
		setOp(appendCopy(base, "range", rangeName, "start"), pool.RangeStart),
		setOp(appendCopy(base, "range", rangeName, "stop"), pool.RangeEnd),
		setOp(appendCopy(base, "option", "default-router"), pool.Gateway),
	)
	if p.Previous != nil {
		for _, oldDNS := range p.Previous.DNSServers {
			if !containsString(pool.DNSServers, oldDNS) {
				ops = append(ops, deleteOp(appendCopy(base, "option", "name-server", oldDNS)))
			}
		}
	}
	for _, dns := range pool.DNSServers {
		ops = append(ops, setOp(appendCopy(base, "option", "name-server"), dns))
	}
	return ops
}

func dhcpPoolDeleteOps(p DhcpPoolDeletePayload) []VyosOp {
	if p.DeleteDhcpService {
		return []VyosOp{deleteOp([]string{"service", "dhcp-server"})}
	}
	if p.DeleteSharedNetwork {
		return []VyosOp{deleteOp([]string{"service", "dhcp-server", "shared-network-name", p.Pool.NetworkName})}
	}
	return []VyosOp{deleteOp([]string{"service", "dhcp-server", "shared-network-name", p.Pool.NetworkName, "subnet", p.Pool.Subnet})}
}

func dnsHostMappingUpsertOps(p DnsHostMappingUpsertPayload) []VyosOp {
	base := []string{"system", "static-host-mapping", "host-name", p.Mapping.Hostname}
	var ops []VyosOp
	if p.Previous != nil {
		ops = append(ops, deleteOp(base))
	}
	ops = append(ops, setOp(appendCopy(base, "inet"), p.Mapping.IP))
	for _, alias := range p.Mapping.Aliases {
		ops = append(ops, setOp(appendCopy(base, "alias"), alias))
	}
	return ops
}

func dnsHostMappingDeleteOps(p DnsHostMappingDeletePayload) []VyosOp {
	return []VyosOp{deleteOp([]string{"system", "static-host-mapping", "host-name", p.Mapping.Hostname})}
}

func firewallRuleSwapOps(p FirewallRuleSwapPayload) ([]VyosOp, error) {
	family := normalizeFirewallFamily(p.Family)
	if family == "" {
		return nil, fmt.Errorf("unsupported firewall address family")
	}
	ops := []VyosOp{
		deleteOp([]string{"firewall", family, p.Chain, "filter", "rule", strconv.Itoa(p.FirstID)}),
		deleteOp([]string{"firewall", family, p.Chain, "filter", "rule", strconv.Itoa(p.SecondID)}),
	}
	firstOps, err := firewallRuleOps(p.Chain, p.NewFirst)
	if err != nil {
		return nil, err
	}
	secOps, err := firewallRuleOps(p.Chain, p.NewSec)
	if err != nil {
		return nil, err
	}
	ops = append(ops, firstOps...)
	ops = append(ops, secOps...)
	return ops, nil
}

func natPortForwardWizardOps(p NatPortForwardWizardPayload) ([]VyosOp, error) {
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
	if p.FirewallRule != nil {
		fwOps, err := firewallRuleOps(p.FirewallRule.Chain, p.FirewallRule.FirewallRule)
		if err != nil {
			return nil, err
		}
		ops = append(ops, fwOps...)
	}
	if p.HairpinDnat != nil {
		hd := p.HairpinDnat
		hbase := []string{"nat", "destination", "rule", strconv.Itoa(hd.RuleID)}
		ops = append(ops,
			setOp(appendCopy(hbase, "description"), hd.Description),
			setOp(appendCopy(hbase, "inbound-interface", "name"), hd.LanInterface),
			setOp(appendCopy(hbase, "protocol"), hd.Protocol),
			setOp(appendCopy(hbase, "destination", "port"), strconv.Itoa(hd.ExternalPort)),
			setOp(appendCopy(hbase, "translation", "address"), hd.InternalAddress),
			setOp(appendCopy(hbase, "translation", "port"), strconv.Itoa(hd.InternalPort)),
		)
		if v := strDeref(hd.WanAddress); v != "" {
			ops = append(ops, setOp(appendCopy(hbase, "destination", "address"), v))
		}
	}
	if p.HairpinSnat != nil {
		hs := p.HairpinSnat
		sbase := []string{"nat", "source", "rule", strconv.Itoa(hs.RuleID)}
		ops = append(ops,
			setOp(appendCopy(sbase, "description"), hs.Description),
			setOp(appendCopy(sbase, "outbound-interface", "name"), hs.LanInterface),
			setOp(appendCopy(sbase, "source", "address"), hs.LanCidr),
			setOp(appendCopy(sbase, "destination", "address"), hs.InternalAddress),
			setOp(appendCopy(sbase, "destination", "port"), strconv.Itoa(hs.InternalPort)),
			setOp(appendCopy(sbase, "protocol"), hs.Protocol),
			setOp(appendCopy(sbase, "translation", "address"), "masquerade"),
		)
	}
	return ops, nil
}

func phase4DiffLines(ops []VyosOp) []string {
	lines := make([]string, 0, len(ops))
	for _, op := range ops {
		prefix := "+ set "
		if op.Op == "delete" {
			prefix = "- delete "
		}
		line := prefix + strings.Join(op.Path, " ")
		if op.Value != nil {
			line += " " + quoteValue(*op.Value)
		}
		lines = append(lines, line)
	}
	return lines
}

// nextSourceNatRuleID allocates a collision-free VyOS source NAT rule ID
// starting at base (e.g. 9000) without ever overwriting an existing SNAT rule.
func nextSourceNatRuleID(existing []SourceNatRule, base int) (int, error) {
	used := make(map[int]bool, len(existing))
	for _, r := range existing {
		used[r.ID] = true
	}
	for id := base; id <= 999990; id += 10 {
		if !used[id] {
			return id, nil
		}
	}
	for id := base; id <= 999999; id++ {
		if !used[id] {
			return id, nil
		}
	}
	return 0, Errorf(409, "RULE_ID_EXHAUSTED", "没有可用的源 NAT 规则编号用于 Hairpin NAT。")
}

// findDnatCompanions discovers all companion rules owned by parentDnatID via
// the unforgeable `[VP:dnat:<id>] ` description prefix, plus the pre-hardening
// legacy forward rule prefix `DNAT #<id> 放行 · ` so upgrades never orphan rules.
func findDnatCompanions(ctx *PrepareContext, parentDnatID int) (fwIDs, dnatIDs, snatIDs []int) {
	prefix := fmt.Sprintf("[VP:dnat:%d] ", parentDnatID)
	legacyFwdPrefix := fmt.Sprintf("DNAT #%d 放行 · ", parentDnatID)
	if fwd := ctx.Firewall[ChainForward]; fwd != nil {
		for _, r := range fwd.Rules {
			if strings.HasPrefix(r.Description, prefix) || strings.HasPrefix(r.Description, legacyFwdPrefix) {
				fwIDs = append(fwIDs, r.ID)
			}
		}
	}
	for _, r := range ctx.NatRules {
		if r.ID != parentDnatID && strings.HasPrefix(r.Description, prefix) {
			dnatIDs = append(dnatIDs, r.ID)
		}
	}
	for _, r := range ctx.SourceNatRules {
		if strings.HasPrefix(r.Description, prefix) {
			snatIDs = append(snatIDs, r.ID)
		}
	}
	return fwIDs, dnatIDs, snatIDs
}
