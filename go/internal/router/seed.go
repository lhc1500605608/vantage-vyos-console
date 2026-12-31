package router

import (
	"strings"

	"vantage/internal/changes"
)

// DemoState is the persisted demo router state stored under kv key demo.state.v1.
type DemoState struct {
	Router              DemoRouter                   `json:"router"`
	Interfaces          []changes.InterfaceInfo      `json:"interfaces"`
	InterfaceMembers    map[string][]string          `json:"interfaceMembers,omitempty"`
	WireguardInterfaces []changes.WireGuardInterface `json:"wireguardInterfaces"`
	Firewall            changes.FirewallSet          `json:"firewall"`
	FirewallAliases     []changes.FirewallAlias      `json:"firewallAliases"`
	Nat                 DemoNat                      `json:"nat"`
	Routes              []changes.StaticRoute        `json:"routes"`
	Clients             []changes.ClientDevice       `json:"clients"`
	Dhcp                DemoDhcp                     `json:"dhcp"`
	SecurityEvents      []changes.SecurityEvent      `json:"securityEvents"`
}

type DemoRouter struct {
	Hostname string `json:"hostname"`
	Model    string `json:"model"`
	Version  string `json:"version"`
	Site     string `json:"site"`
	Timezone string `json:"timezone"`
	BootAt   int64  `json:"bootAt"`
}

type DemoNat struct {
	Rules      []changes.NatRule  `json:"rules"`
	Masquerade changes.Masquerade `json:"masquerade"`
}

type DemoDhcp struct {
	Pools        []changes.DhcpPool          `json:"pools"`
	Leases       []changes.DhcpLease         `json:"leases"`
	Reservations []changes.DhcpReservation   `json:"reservations"`
	DNSUpstreams []changes.DnsUpstream       `json:"dnsUpstreams"`
	HostMappings []changes.StaticHostMapping `json:"hostMappings"`
}

// createWireGuardSeed builds the single wg0 interface with fresh X25519 keys.
func createWireGuardSeed(now int64) []changes.WireGuardInterface {
	newKey := func() string {
		pub, _, err := changes.GenerateWireGuardKeyPair()
		if err != nil {
			panic("generate WireGuard key: " + err.Error())
		}
		return pub
	}
	keepalive := func(v int) *int { return &v }
	ifaceKey, laptopKey, nasKey, travelKey := newKey(), newKey(), newKey(), newKey()
	return []changes.WireGuardInterface{{
		Name: "wg0", Description: "WireGuard · 远程接入", Addresses: []string{"10.88.0.1/24"},
		ListenPort: changes.Ptr(51820), MTU: changes.Ptr(1420), PrivateKeyConfigured: true,
		PublicKey: changes.Ptr(ifaceKey), Enabled: true,
		Peers: []changes.WireGuardPeer{
			{
				Name: "laptop-chen", Description: "陈工的移动办公笔记本", PublicKey: laptopKey,
				PresharedKeyConfigured: false, Endpoint: nil, AllowedIPs: []string{"10.88.0.2/32"},
				PersistentKeepalive: keepalive(25), Enabled: true, LatestHandshakeAt: changes.Ptr(now - 38_000),
				RxBytes: changes.Ptr(float64(2_684_612_480)), TxBytes: changes.Ptr(float64(438_960_128)),
			},
			{
				Name: "nas-backup", Description: "财务 NAS 异地加密备份", PublicKey: nasKey,
				PresharedKeyConfigured: true, Endpoint: changes.Ptr("198.51.100.24:51820"), AllowedIPs: []string{"10.88.0.3/32"},
				PersistentKeepalive: keepalive(30), Enabled: true, LatestHandshakeAt: changes.Ptr(now - 5*60_000),
				RxBytes: changes.Ptr(float64(184_227_136_768)), TxBytes: changes.Ptr(float64(21_458_763_776)),
			},
			{
				Name: "travel-router", Description: "差旅随身路由器（当前离线）", PublicKey: travelKey,
				PresharedKeyConfigured: false, Endpoint: changes.Ptr("198.51.100.77:51820"), AllowedIPs: []string{"10.88.0.16/28"},
				PersistentKeepalive: keepalive(25), Enabled: true, LatestHandshakeAt: nil, RxBytes: nil, TxBytes: nil,
			},
		},
	}}
}

func seedRule(now int64, id int, description, action string, mod func(r *changes.FirewallRule)) changes.FirewallRule {
	r := changes.FirewallRule{
		ID: id, Description: description, Action: action, Enabled: true,
		Hits: changes.Ptr(int64(0)), Bytes: changes.Ptr(float64(0)), CreatedAt: changes.Ptr(now - 90*demoDay),
	}
	if mod != nil {
		mod(&r)
	}
	return r
}

// CreateSeedState builds the full deterministic demo router state at time now.
func CreateSeedState(now int64) *DemoState {
	clients := seedClients(now)
	wireguardInterfaces := createWireGuardSeed(now)

	mac := func(s string) *string { return &s }
	intp := func(v int) *int { return &v }
	int64p := func(v int64) *int64 { return &v }
	floatp := func(v float64) *float64 { return &v }

	interfaces := []changes.InterfaceInfo{
		{
			Name: "eth0", Type: "ethernet", Description: "WAN · 电信千兆", Addresses: []string{"203.0.113.42/24"},
			Mac: mac("52:54:00:8F:3A:10"), MTU: 1500, SpeedMbps: intp(1000), AdminUp: true, OperStatus: "up",
			RxBps: floatp(684_000_000), TxBps: floatp(96_000_000), RxBytes: floatp(8_942_613_240_000), TxBytes: floatp(1_284_902_110_000),
			RxErrors: int64p(0), TxErrors: int64p(0),
		},
		{
			Name: "eth1", Type: "ethernet", Description: "LAN · 办公与无线", Addresses: []string{"10.10.10.1/24"},
			Mac: mac("52:54:00:8F:3A:11"), MTU: 1500, SpeedMbps: intp(1000), AdminUp: true, OperStatus: "up",
			RxBps: floatp(214_000_000), TxBps: floatp(486_000_000), RxBytes: floatp(2_412_880_120_000), TxBytes: floatp(5_884_210_400_000),
			RxErrors: int64p(0), TxErrors: int64p(2),
		},
		{
			Name: "eth2", Type: "ethernet", Description: "LAN · 访客与 IoT", Addresses: []string{"10.20.30.1/24"},
			Mac: mac("52:54:00:8F:3A:12"), MTU: 1500, SpeedMbps: intp(1000), AdminUp: true, OperStatus: "up",
			RxBps: floatp(46_000_000), TxBps: floatp(132_000_000), RxBytes: floatp(486_210_000_000), TxBytes: floatp(1_124_800_000_000),
			RxErrors: int64p(0), TxErrors: int64p(0),
		},
		{
			Name: "eth3", Type: "ethernet", Description: "DMZ · 服务器区", Addresses: []string{"172.16.30.1/24"},
			Mac: mac("52:54:00:8F:3A:13"), MTU: 1500, SpeedMbps: intp(1000), AdminUp: true, OperStatus: "up",
			RxBps: floatp(38_000_000), TxBps: floatp(94_000_000), RxBytes: floatp(388_420_000_000), TxBytes: floatp(824_100_000_000),
			RxErrors: int64p(0), TxErrors: int64p(0),
		},
		{
			Name: "eth4", Type: "ethernet", Description: "WAN2 · 联通备用", Addresses: []string{},
			Mac: mac("52:54:00:8F:3A:14"), MTU: 1500, SpeedMbps: intp(1000), AdminUp: true, OperStatus: "down",
			RxBps: floatp(0), TxBps: floatp(0), RxBytes: floatp(0), TxBytes: floatp(0),
			RxErrors: int64p(0), TxErrors: int64p(0),
		},
		{
			Name: "wg0", Type: "wireguard", Description: "WireGuard · 远程接入", Addresses: []string{"10.88.0.1/24"},
			Mac: nil, MTU: 1420, SpeedMbps: nil, AdminUp: true, OperStatus: "up",
			RxBps: floatp(12_400_000), TxBps: floatp(18_200_000), RxBytes: floatp(124_880_000_000), TxBytes: floatp(186_210_000_000),
			RxErrors: nil, TxErrors: nil,
		},
	}

	firewallAliases := []changes.FirewallAlias{
		{
			Name: "OFFICE_NETS", Type: "network", Description: "办公网与 VPN 客户端地址池",
			Members: []string{"10.10.10.0/24", "10.88.0.0/24"}, UsedBy: 0, CreatedAt: int64p(now - 60*demoDay),
		},
		{
			Name: "WEB_PORTS", Type: "port", Description: "常见 Web 与备用 HTTPS 端口",
			Members: []string{"80", "443", "8080-8443"}, UsedBy: 0, CreatedAt: int64p(now - 45*demoDay),
		},
		{
			Name: "ADMIN_WORKSTATIONS", Type: "address", Description: "允许管理路由器的运维终端",
			Members: []string{"10.10.10.50", "10.10.10.51", "10.88.0.10-10.88.0.20"}, UsedBy: 0, CreatedAt: int64p(now - 30*demoDay),
		},
		{
			Name: "PRINTFARM_MACS", Type: "mac", Description: "办公区打印机网卡",
			Members: []string{"A8:60:B6:1C:4E:31"}, UsedBy: 0, CreatedAt: int64p(now - 20*demoDay),
		},
	}

	forwardRules := []changes.FirewallRule{
		seedRule(now, 10, "办公网访问互联网", "accept", func(r *changes.FirewallRule) {
			r.Source = changes.Ptr("10.10.10.0/24")
			r.Hits = changes.Ptr(int64(9_842_113))
			r.Bytes = changes.Ptr(4.82e12)
			r.LastHitAt = changes.Ptr(now - 2_000)
		}),
		seedRule(now, 20, "访客网 Web 浏览", "accept", func(r *changes.FirewallRule) {
			r.Protocol = changes.Ptr("tcp")
			r.Source = changes.Ptr("10.20.30.0/24")
			r.DestinationPort = changes.Ptr("443")
			r.Hits = changes.Ptr(int64(1_284_902))
			r.Bytes = changes.Ptr(6.4e11)
			r.LastHitAt = changes.Ptr(now - 3_000)
		}),
		seedRule(now, 30, "禁止访客访问办公网", "drop", func(r *changes.FirewallRule) {
			r.Source = changes.Ptr("10.20.30.0/24")
			r.Destination = changes.Ptr("10.10.10.0/24")
			r.Log = true
			r.Hits = changes.Ptr(int64(12_846))
			r.Bytes = changes.Ptr(8.4e7)
			r.LastHitAt = changes.Ptr(now - 180_000)
		}),
		seedRule(now, 35, "办公网访问 Web 服务（对象引用示例）", "accept", func(r *changes.FirewallRule) {
			r.Protocol = changes.Ptr("tcp_udp")
			r.SourceGroup = &changes.FirewallAliasRef{Type: "network", Name: "OFFICE_NETS"}
			r.DestinationPortGroup = &changes.FirewallAliasRef{Type: "port", Name: "WEB_PORTS"}
			r.Log = false
			r.Hits = changes.Ptr(int64(3_624_910))
			r.Bytes = changes.Ptr(2.16e12)
			r.LastHitAt = changes.Ptr(now - 5_000)
		}),
		seedRule(now, 40, "允许 VPN 客户端访问办公网", "accept", func(r *changes.FirewallRule) {
			r.Source = changes.Ptr("10.88.0.0/24")
			r.Destination = changes.Ptr("10.10.10.0/24")
			r.Hits = changes.Ptr(int64(48_210))
			r.Bytes = changes.Ptr(9.2e10)
			r.LastHitAt = changes.Ptr(now - 8_000)
		}),
		seedRule(now, 50, "安全封禁 · C2 回连地址", "drop", func(r *changes.FirewallRule) {
			r.Source = changes.Ptr("203.0.113.184")
			r.Log = true
			r.Hits = changes.Ptr(int64(386))
			r.Bytes = changes.Ptr(2.1e7)
			r.LastHitAt = changes.Ptr(now - 240_000)
			r.CreatedAt = changes.Ptr(now - 4*3_600_000)
			r.ManagedBy = changes.Ptr("security")
			r.GroupID = changes.Ptr("grp-seed-184")
		}),
		seedRule(now, 60, "放行办公网 ICMP 诊断", "accept", func(r *changes.FirewallRule) {
			r.Protocol = changes.Ptr("icmp")
			r.Source = changes.Ptr("10.10.10.0/24")
			r.Hits = changes.Ptr(int64(2_310))
			r.Bytes = changes.Ptr(184_800.0)
			r.LastHitAt = changes.Ptr(now - 60_000)
		}),
	}

	inputRules := []changes.FirewallRule{
		seedRule(now, 10, "允许办公网管理 SSH", "accept", func(r *changes.FirewallRule) {
			r.Protocol = changes.Ptr("tcp")
			r.Source = changes.Ptr("10.10.10.0/24")
			r.DestinationPort = changes.Ptr("22")
			r.Hits = changes.Ptr(int64(1_842))
			r.Bytes = changes.Ptr(4_820_000.0)
			r.LastHitAt = changes.Ptr(now - 30_000)
		}),
		seedRule(now, 20, "允许 WireGuard 接入", "accept", func(r *changes.FirewallRule) {
			r.Protocol = changes.Ptr("udp")
			r.DestinationPort = changes.Ptr("51820")
			r.Hits = changes.Ptr(int64(92_114))
			r.Bytes = changes.Ptr(1.86e11)
			r.LastHitAt = changes.Ptr(now - 5_000)
		}),
		seedRule(now, 30, "允许办公网 DNS 查询", "accept", func(r *changes.FirewallRule) {
			r.Protocol = changes.Ptr("udp")
			r.Source = changes.Ptr("10.10.10.0/24")
			r.DestinationPort = changes.Ptr("53")
			r.Hits = changes.Ptr(int64(482_110))
			r.Bytes = changes.Ptr(6.4e7)
			r.LastHitAt = changes.Ptr(now - 1_000)
		}),
		seedRule(now, 40, "允许办公网 DHCP 请求", "accept", func(r *changes.FirewallRule) {
			r.Protocol = changes.Ptr("udp")
			r.Source = changes.Ptr("10.10.10.0/24")
			r.DestinationPort = changes.Ptr("67")
			r.Hits = changes.Ptr(int64(8_420))
			r.Bytes = changes.Ptr(3_120_000.0)
			r.LastHitAt = changes.Ptr(now - 120_000)
		}),
		seedRule(now, 50, "安全封禁 · SSH 暴力破解来源", "drop", func(r *changes.FirewallRule) {
			r.Source = changes.Ptr("198.51.100.77")
			r.Log = true
			r.Hits = changes.Ptr(int64(128))
			r.Bytes = changes.Ptr(18_400.0)
			r.LastHitAt = changes.Ptr(now - 660_000)
			r.CreatedAt = changes.Ptr(now - 11*60_000)
			r.ManagedBy = changes.Ptr("security")
			r.GroupID = changes.Ptr("grp-seed-ssh")
		}),
		seedRule(now, 60, "安全封禁 · C2 回连地址", "drop", func(r *changes.FirewallRule) {
			r.Source = changes.Ptr("203.0.113.184")
			r.Log = true
			r.Hits = changes.Ptr(int64(12))
			r.Bytes = changes.Ptr(1_920.0)
			r.LastHitAt = changes.Ptr(now - 240_000)
			r.CreatedAt = changes.Ptr(now - 4*3_600_000)
			r.ManagedBy = changes.Ptr("security")
			r.GroupID = changes.Ptr("grp-seed-184")
		}),
	}

	outputRules := []changes.FirewallRule{
		seedRule(now, 10, "记录路由器管理面出站", "accept", func(r *changes.FirewallRule) {
			r.Protocol = changes.Ptr("tcp")
			r.DestinationPort = changes.Ptr("443")
			r.Log = true
			r.Hits = changes.Ptr(int64(4_210))
			r.Bytes = changes.Ptr(8_420_000.0)
			r.LastHitAt = changes.Ptr(now - 45_000)
		}),
	}

	firewall := changes.FirewallSet{
		changes.ChainForward: {Name: "forward", DefaultAction: "drop", Rules: forwardRules},
		changes.ChainInput:   {Name: "input", DefaultAction: "drop", Rules: inputRules},
		changes.ChainOutput:  {Name: "output", DefaultAction: "accept", Rules: outputRules},
	}

	natRules := []changes.NatRule{
		{
			ID: 10, Description: "财务 NAS 远程桌面", Protocol: "tcp", InboundInterface: "eth0", ExternalPort: 3389,
			InternalAddress: "10.10.10.20", InternalPort: 3389, SourceCidr: nil, Enabled: true,
			Hits: changes.Ptr(int64(1_842)), Bytes: changes.Ptr(2.4e9), CreatedAt: changes.Ptr(now - 60*demoDay),
		},
		{
			ID: 20, Description: "分支 VPN 备用入口", Protocol: "udp", InboundInterface: "eth0", ExternalPort: 51820,
			InternalAddress: "10.10.10.8", InternalPort: 51820, SourceCidr: nil, Enabled: false,
			Hits: changes.Ptr(int64(0)), Bytes: changes.Ptr(0.0), CreatedAt: changes.Ptr(now - 30*demoDay),
		},
		{
			ID: 30, Description: "测试环境 Web 入口", Protocol: "tcp", InboundInterface: "eth0", ExternalPort: 8443,
			InternalAddress: "172.16.30.10", InternalPort: 443, SourceCidr: changes.Ptr("203.0.113.0/24"), Enabled: true,
			Hits: changes.Ptr(int64(312)), Bytes: changes.Ptr(1.8e8), CreatedAt: changes.Ptr(now - 14*demoDay),
		},
	}

	routes := []changes.StaticRoute{
		{Destination: "0.0.0.0/0", NextHop: "203.0.113.1", Description: "主 WAN 默认路由", Enabled: true, CreatedAt: changes.Ptr(now - 90*demoDay)},
		{Destination: "172.16.99.0/24", NextHop: "10.10.10.5", Description: "实验室测试网段", Enabled: true, CreatedAt: changes.Ptr(now - 20*demoDay)},
		{Destination: "192.168.50.0/24", NextHop: "10.10.10.2", Description: "分支备份链路（临时）", Enabled: false, CreatedAt: changes.Ptr(now - 8*demoDay)},
		{Destination: "10.200.0.0/16", NextHop: "10.10.10.254", Description: "灾备演练网段", Enabled: true, CreatedAt: changes.Ptr(now - 3*demoDay)},
	}

	pools := []changes.DhcpPool{
		{
			ID: "lan-office", NetworkName: "LAN_OFFICE", Subnet: "10.10.10.0/24", RangeStart: "10.10.10.100", RangeEnd: "10.10.10.220",
			Gateway: "10.10.10.1", DNSServers: []string{"10.10.10.1", "223.5.5.5"}, LeaseTimeSeconds: 86_400,
		},
		{
			ID: "lan-guest", NetworkName: "LAN_GUEST", Subnet: "10.20.30.0/24", RangeStart: "10.20.30.40", RangeEnd: "10.20.30.180",
			Gateway: "10.20.30.1", DNSServers: []string{"10.20.30.1", "119.29.29.29"}, LeaseTimeSeconds: 7_200,
		},
	}

	reservations := []changes.DhcpReservation{
		{ID: "res-nas-finance", Hostname: "finance-nas", IP: "10.10.10.20", Mac: "24:5E:BE:0A:11:8C", NetworkName: "LAN_OFFICE", Subnet: "10.10.10.0/24", CreatedAt: changes.Ptr(now - 180*demoDay)},
		{ID: "res-printer-01", Hostname: "printer-01", IP: "10.10.10.31", Mac: "00:1B:A9:4C:2D:6F", NetworkName: "LAN_OFFICE", Subnet: "10.10.10.0/24", CreatedAt: changes.Ptr(now - 150*demoDay)},
		{ID: "res-lab-01", Hostname: "lab-01", IP: "10.10.10.88", Mac: "B4:2E:99:AA:32:0F", NetworkName: "LAN_OFFICE", Subnet: "10.10.10.0/24", CreatedAt: changes.Ptr(now - 40*demoDay)},
		{ID: "res-iot-gw", Hostname: "iot-gateway", IP: "10.20.30.18", Mac: "50:02:91:BD:77:10", NetworkName: "LAN_GUEST", Subnet: "10.20.30.0/24", CreatedAt: changes.Ptr(now - 120*demoDay)},
	}

	leases := make([]changes.DhcpLease, 0, len(clients))
	leaseIndex := 0
	for _, client := range clients {
		// Only LAN and guest addresses are leased by the demo DHCP server.
		pool := poolForIP(pools, client.IP)
		if pool == nil {
			continue
		}
		active := client.Online
		var expiresAt int64
		if active {
			expiresAt = now + int64(leaseIndex+2)*1_800_000 + 3_600_000
		} else {
			expiresAt = now - int64(leaseIndex+1)*3_600_000
		}
		static := false
		for _, res := range reservations {
			if res.IP == client.IP {
				static = true
				break
			}
		}
		leases = append(leases, changes.DhcpLease{
			ID: "lease-" + client.ID, Hostname: client.Hostname, IP: client.IP, Mac: client.Mac, PoolID: pool.ID,
			Status: map[bool]string{true: "active", false: "expired"}[active], ExpiresAt: changes.Ptr(expiresAt), IsStatic: static,
		})
		leaseIndex++
	}

	dnsUpstreams := []changes.DnsUpstream{
		{Address: "223.5.5.5", Protocol: "UDP", LatencyMs: changes.Ptr(int64(11)), Status: "healthy", Queries24h: changes.Ptr(int64(184_210))},
		{Address: "119.29.29.29", Protocol: "UDP", LatencyMs: changes.Ptr(int64(16)), Status: "healthy", Queries24h: changes.Ptr(int64(92_480))},
		{Address: "https://dns.alidns.com/dns-query", Protocol: "DoH", LatencyMs: changes.Ptr(int64(24)), Status: "healthy", Queries24h: changes.Ptr(int64(38_120))},
		{Address: "1.1.1.1", Protocol: "DoT", LatencyMs: changes.Ptr(int64(186)), Status: "degraded", Queries24h: changes.Ptr(int64(4_210))},
	}

	securityEvents := []changes.SecurityEvent{
		{
			ID: "evt-001", Ts: now - 4*60_000, Severity: "critical", Title: "检测到疑似 C2 外联并已阻断", Category: "command_and_control",
			Description: "研发测试机周期性访问新注册域名 nx-sync.example，流量特征与已知 C2 Beacon 模板匹配。防火墙已丢弃后续会话。",
			SourceIP:    changes.Ptr("10.10.10.88"), SourcePort: changes.Ptr(51422), TargetIP: changes.Ptr("203.0.113.184"), TargetPort: changes.Ptr(443),
			ClientID: changes.Ptr("lab-01"), ClientName: changes.Ptr("研发测试机"), Action: "blocked", Rule: changes.Ptr("FORWARD-50"),
			Signature: changes.Ptr("ET MALWARE Demo C2 Beacon Activity"), Protocol: changes.Ptr("TCP"), Domain: changes.Ptr("nx-sync.example"), Count: changes.Ptr(37), Resolved: false,
		},
		{
			ID: "evt-002", Ts: now - 11*60_000, Severity: "high", Title: "SSH 暴力破解尝试", Category: "bruteforce",
			Description: "外部地址在 3 分钟内发起 128 次 SSH 登录尝试，全部被管理面策略丢弃。",
			SourceIP:    changes.Ptr("198.51.100.77"), SourcePort: changes.Ptr(40312), TargetIP: changes.Ptr("203.0.113.42"), TargetPort: changes.Ptr(22),
			ClientID: nil, ClientName: nil, Action: "blocked", Rule: changes.Ptr("INPUT-50"),
			Signature: changes.Ptr("SSH-AUTH-BRUTEFORCE"), Protocol: changes.Ptr("TCP"), Domain: nil, Count: changes.Ptr(128), Resolved: false,
		},
		{
			ID: "evt-003", Ts: now - 19*60_000, Severity: "high", Title: "内网主机发起端口扫描", Category: "recon",
			Description: "访客终端在 42 秒内探测办公网段 1,024 个端口，命中横向扫描行为模型。",
			SourceIP:    changes.Ptr("10.20.30.57"), SourcePort: nil, TargetIP: changes.Ptr("10.10.10.0/24"), TargetPort: nil,
			ClientID: changes.Ptr("guest-iphone"), ClientName: changes.Ptr("访客 iPhone 15"), Action: "alerted", Rule: changes.Ptr("审计引擎 · 横向探测"),
			Signature: changes.Ptr("RECON-TCP-SWEEP"), Protocol: changes.Ptr("TCP"), Domain: nil, Count: changes.Ptr(1024), Resolved: false,
		},
		{
			ID: "evt-004", Ts: now - 34*60_000, Severity: "high", Title: "挖矿域名通信被拦截", Category: "malware",
			Description: "IoT 网关尝试解析并连接矿池域名 pool.example，威胁情报命中，连接已阻断。",
			SourceIP:    changes.Ptr("10.20.30.18"), SourcePort: changes.Ptr(49102), TargetIP: changes.Ptr("203.0.113.219"), TargetPort: changes.Ptr(3333),
			ClientID: changes.Ptr("iot-gw"), ClientName: changes.Ptr("IoT 环境网关"), Action: "blocked", Rule: changes.Ptr("威胁情报 · 矿池"),
			Signature: changes.Ptr("ET CRYPTO Demo Mining Pool Domain"), Protocol: changes.Ptr("TCP"), Domain: changes.Ptr("pool.example"), Count: changes.Ptr(6), Resolved: false,
		},
		{
			ID: "evt-005", Ts: now - 52*60_000, Severity: "medium", Title: "DNS 隧道特征", Category: "dns_tunnel",
			Description: "IoT 网关持续向 t.untrusted.example 发送高熵长子域名查询，疑似 DNS 隧道外传。",
			SourceIP:    changes.Ptr("10.20.30.18"), SourcePort: changes.Ptr(53533), TargetIP: changes.Ptr("10.10.10.1"), TargetPort: changes.Ptr(53),
			ClientID: changes.Ptr("iot-gw"), ClientName: changes.Ptr("IoT 环境网关"), Action: "alerted", Rule: changes.Ptr("审计引擎 · DNS 异常"),
			Signature: changes.Ptr("DNS-TUNNEL-HEURISTIC"), Protocol: changes.Ptr("UDP"), Domain: changes.Ptr("t.untrusted.example"), Count: changes.Ptr(214), Resolved: false,
		},
		{
			ID: "evt-006", Ts: now - 78*60_000, Severity: "medium", Title: "访客终端访问管理端口", Category: "policy",
			Description: "访客网终端尝试连接办公网主机的 445 端口，被转发过滤规则 #30 丢弃。",
			SourceIP:    changes.Ptr("10.20.30.61"), SourcePort: changes.Ptr(50212), TargetIP: changes.Ptr("10.10.10.20"), TargetPort: changes.Ptr(445),
			ClientID: changes.Ptr("guest-android"), ClientName: changes.Ptr("访客 Android"), Action: "blocked", Rule: changes.Ptr("FORWARD-30"),
			Signature: nil, Protocol: changes.Ptr("TCP"), Domain: nil, Count: changes.Ptr(14), Resolved: true,
		},
		{
			ID: "evt-007", Ts: now - 125*60_000, Severity: "medium", Title: "非工作时段大流量上传", Category: "data_exfil",
			Description: "财务部 NAS 向外部对象存储上传 12.4 GB 数据，超出该终端历史基线 3.2 倍。",
			SourceIP:    changes.Ptr("10.10.10.20"), SourcePort: changes.Ptr(51888), TargetIP: changes.Ptr("203.0.113.200"), TargetPort: changes.Ptr(443),
			ClientID: changes.Ptr("nas-finance"), ClientName: changes.Ptr("财务部 NAS"), Action: "alerted", Rule: changes.Ptr("审计引擎 · 流量基线"),
			Signature: nil, Protocol: changes.Ptr("TCP"), Domain: changes.Ptr("backup.example"), Count: changes.Ptr(1), Resolved: false,
		},
		{
			ID: "evt-008", Ts: now - 190*60_000, Severity: "low", Title: "加密流量使用非常用端口", Category: "policy",
			Description: "办公终端通过 TCP 8443 连接外部 CDN，未命中威胁情报，仅作审计记录。",
			SourceIP:    changes.Ptr("10.10.10.36"), SourcePort: changes.Ptr(53022), TargetIP: changes.Ptr("203.0.113.150"), TargetPort: changes.Ptr(8443),
			ClientID: changes.Ptr("dev-lin-mbp"), ClientName: changes.Ptr("林晓的 MacBook Pro"), Action: "alerted", Rule: changes.Ptr("审计引擎 · 加密流量"),
			Signature: nil, Protocol: changes.Ptr("TCP"), Domain: changes.Ptr("cdn.example"), Count: changes.Ptr(3), Resolved: true,
		},
	}

	return &DemoState{
		Router: DemoRouter{
			Hostname: "edge-gw-01", Model: "Vantage Edge · x86_64", Version: "VyOS 1.5 · Circinus",
			Site: "上海总部 · HQ", Timezone: "Asia/Shanghai",
			BootAt: now - (17*demoDay + 6*3_600_000 + 42*60_000),
		},
		Interfaces:          interfaces,
		WireguardInterfaces: wireguardInterfaces,
		Firewall:            firewall,
		FirewallAliases:     firewallAliases,
		Nat:                 DemoNat{Rules: natRules, Masquerade: changes.Masquerade{Enabled: true, InterfaceName: changes.Ptr("eth0")}},
		Routes:              routes,
		Clients:             clients,
		Dhcp:                DemoDhcp{Pools: pools, Leases: leases, Reservations: reservations, DNSUpstreams: dnsUpstreams},
		SecurityEvents:      securityEvents,
	}
}

// poolForIP finds the pool whose /24 contains ip (demo pools are all /24s).
func poolForIP(pools []changes.DhcpPool, ip string) *changes.DhcpPool {
	for i := range pools {
		parts := strings.Split(pools[i].Subnet, "/")
		prefix := parts[0]
		if idx := strings.LastIndex(prefix, "."); idx > 0 {
			if strings.HasPrefix(ip, prefix[:idx+1]) {
				return &pools[i]
			}
		}
	}
	return nil
}
