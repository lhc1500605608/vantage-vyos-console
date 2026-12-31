package router

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"vantage/internal/changes"
	"vantage/internal/hostfacts"
	"vantage/internal/telemetry"
)

const demoStateKey = "demo.state.v1"

var blockedReasonPrefix = regexp.MustCompile(`^安全封禁\s*·\s*`)

// DemoOptions configures the deterministic demo router.
type DemoOptions struct {
	Telemetry      Telemetry
	Now            func() time.Time
	ConfirmSeconds int
	NetflowPort    *int
	HTTPIngest     bool
}

// DemoService implements Service on top of a persisted, deterministic demo state
// (kv key demo.state.v1) that mutates in memory on apply and is persisted on
// confirm, revert or event resolution.
type DemoService struct {
	db             *sql.DB
	telemetry      Telemetry
	now            func() time.Time
	confirmSeconds int
	netflowPort    *int
	httpIngest     bool
	loadedAt       int64

	mu    sync.RWMutex
	state *DemoState
}

// NewDemoService loads the persisted demo state or seeds a fresh one.
func NewDemoService(db *sql.DB, opts DemoOptions) (*DemoService, error) {
	clock := opts.Now
	if clock == nil {
		clock = time.Now
	}
	confirmSeconds := opts.ConfirmSeconds
	if confirmSeconds <= 0 {
		confirmSeconds = 90
	}
	if confirmSeconds > 600 {
		confirmSeconds = 600
	}
	s := &DemoService{
		db:             db,
		telemetry:      telemetryOrNoop(opts.Telemetry),
		now:            clock,
		confirmSeconds: confirmSeconds,
		netflowPort:    opts.NetflowPort,
		httpIngest:     opts.HTTPIngest,
		loadedAt:       clock().UnixMilli(),
	}
	now := s.loadedAt
	stored, ok, err := getKvString(db, demoStateKey)
	if err != nil {
		return nil, err
	}
	loaded := false
	if ok {
		var state DemoState
		if err := json.Unmarshal([]byte(stored), &state); err == nil {
			s.state = &state
			loaded = true
		}
	}
	if !loaded {
		s.state = CreateSeedState(now)
		if err := s.persistLocked(); err != nil {
			return nil, err
		}
	}
	s.migrateLocked(now)
	return s, nil
}

// migrateLocked back-fills fields that older persisted demo states may lack.
func (s *DemoService) migrateLocked(now int64) {
	state := s.state
	if state.FirewallAliases == nil {
		state.FirewallAliases = []changes.FirewallAlias{}
	}
	if state.WireguardInterfaces == nil {
		state.WireguardInterfaces = createWireGuardSeed(now)
	}
	if state.Firewall == nil {
		state.Firewall = changes.FirewallSet{}
	}
	for _, chain := range changes.ChainNames {
		cs := state.Firewall[chain]
		if cs == nil {
			cs = &changes.FirewallChainState{Name: chain, DefaultAction: "accept", Rules: []changes.FirewallRule{}}
			state.Firewall[chain] = cs
		}
		if cs.Rules == nil {
			cs.Rules = []changes.FirewallRule{}
		}
		if cs.Name == "" {
			cs.Name = chain
		}
	}
	if state.Interfaces == nil {
		state.Interfaces = []changes.InterfaceInfo{}
	}
	if state.Routes == nil {
		state.Routes = []changes.StaticRoute{}
	}
	if state.Clients == nil {
		state.Clients = []changes.ClientDevice{}
	}
	if state.SecurityEvents == nil {
		state.SecurityEvents = []changes.SecurityEvent{}
	}
	if state.Nat.Rules == nil {
		state.Nat.Rules = []changes.NatRule{}
	}
}

func getKvString(db *sql.DB, key string) (string, bool, error) {
	var value string
	err := db.QueryRow(`SELECT value FROM kv WHERE key = ?`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return value, true, nil
}

func setKvString(db *sql.DB, key, value string) error {
	_, err := db.Exec(`INSERT INTO kv(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

func (s *DemoService) persistLocked() error {
	raw, err := json.Marshal(s.state)
	if err != nil {
		return err
	}
	return setKvString(s.db, demoStateKey, string(raw))
}

// cloneJSON deep-copies v through its JSON representation.
func cloneJSON[T any](v T) T {
	raw, err := json.Marshal(v)
	if err != nil {
		panic("router: marshal clone: " + err.Error())
	}
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		panic("router: unmarshal clone: " + err.Error())
	}
	return out
}

// Mode implements changes.Router and Service.
func (s *DemoService) Mode() string { return changes.ModeDemo }

// RouterName returns the configured demo hostname.
func (s *DemoService) RouterName() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state.Router.Hostname
}

func (s *DemoService) nowMs() int64 { return s.now().UnixMilli() }

func (s *DemoService) routerMetaLocked(now int64) RouterMeta {
	r := s.state.Router
	return RouterMeta{
		Hostname: r.Hostname, Version: r.Version, Model: r.Model, Site: r.Site, Timezone: r.Timezone,
		UptimeSeconds: changes.Ptr((now - r.BootAt) / 1000),
	}
}

func healthAt(now int64) changes.HealthData {
	down, _ := TrafficAt(now)
	cpu := roundTo(18+down*0.034+2.6*math.Sin(float64(now)/23_000)+1.2*math.Sin(float64(now)/6_000), 1)
	memory := roundTo(44.2+2.4*math.Sin(float64(now)/91_000)+down*0.004, 1)
	disk := 31.8
	temperature := roundTo(41+down*0.018+0.8*math.Sin(float64(now)/61_000), 1)
	return changes.HealthData{
		CPU: changes.Ptr(cpu), Memory: changes.Ptr(memory), Disk: changes.Ptr(disk), Temperature: changes.Ptr(temperature),
		Load: []float64{roundTo(cpu/26, 2), roundTo(cpu/32, 2), roundTo(cpu/42, 2)},
	}
}

// demoHealth wraps the simulated legacy health block. The live-only host facts
// fields stay unknown/empty in demo mode.
func demoHealth(legacy changes.HealthData) HealthData {
	return HealthData{
		HealthData:   legacy,
		Disks:        []DiskUsage{},
		Temperatures: []TemperatureReading{},
		Errors:       []string{},
	}
}

// demoInterface wraps a simulated interface record with empty live-only
// runtime fields (demo state is synthetic, not observed from a kernel).
func demoInterface(legacy changes.InterfaceInfo) InterfaceInfo {
	addresses := append([]string{}, legacy.Addresses...)
	if addresses == nil {
		addresses = []string{}
	}
	return InterfaceInfo{
		InterfaceInfo:       legacy,
		Configured:          true,
		Origin:              "demo",
		AddressesSource:     "config",
		ConfiguredAddresses: addresses,
		RuntimeAddresses:    []InterfaceAddress{},
	}
}

func demoClient(c changes.ClientDevice) ClientDevice {
	out := ClientDevice{
		ClientDevice: c, IPs: []string{}, Sources: []string{},
	}
	if c.IP != "" {
		out.IPs = []string{c.IP}
	}
	if c.Hostname != "" {
		hostname := c.Hostname
		out.Hostname = &hostname
	}
	if c.Vendor != "" {
		vendor := c.Vendor
		out.Vendor = &vendor
	}
	return out
}

func demoDNSUpstream(upstream changes.DnsUpstream) DnsUpstream {
	return DnsUpstream{DnsUpstream: upstream, Probe: "none"}
}

func (s *DemoService) decorateInterfacesLocked(now int64) []InterfaceInfo {
	down, up := TrafficAt(now)
	elapsedSec := math.Max(0, float64(now-s.loadedAt)/1000)
	rates := map[string][2]float64{
		"eth0": {down, up},
		"eth1": {down*0.29 + 8, down*0.63 + 24},
		"eth2": {down*0.065 + 2, down*0.155 + 5},
		"eth3": {down*0.05 + 1.5, down*0.105 + 3},
		"eth4": {0, 0},
		"wg0":  {down*0.018 + 1.2, down*0.025 + 1.8},
	}
	out := make([]InterfaceInfo, 0, len(s.state.Interfaces))
	for _, iface := range s.state.Interfaces {
		copied := iface
		copied.Addresses = append([]string{}, iface.Addresses...)
		rate, ok := rates[iface.Name]
		if !ok {
			rate = [2]float64{0, 0}
		}
		active := iface.AdminUp && iface.OperStatus == "up"
		rxMbps := 0.0
		txMbps := 0.0
		if active {
			rxMbps = roundTo(rate[0], 2)
			txMbps = roundTo(rate[1], 2)
		}
		rxBps := math.Round(rxMbps * 1_000_000)
		txBps := math.Round(txMbps * 1_000_000)
		copied.RxBps = &rxBps
		copied.TxBps = &txBps
		if iface.RxBytes != nil {
			v := *iface.RxBytes + math.Round(elapsedSec*(rxBps/8))
			copied.RxBytes = &v
		}
		if iface.TxBytes != nil {
			v := *iface.TxBytes + math.Round(elapsedSec*(txBps/8))
			copied.TxBytes = &v
		}
		out = append(out, demoInterface(copied))
	}
	return decorateInterfaceConfig(out, demoInterfaceGuard(s.state))
}

func (s *DemoService) blockedTotalLocked() int64 {
	var total int64
	for _, chain := range changes.ChainNames {
		cs := s.state.Firewall[chain]
		if cs == nil {
			continue
		}
		for _, rule := range cs.Rules {
			if rule.Enabled && rule.Action != "accept" && rule.Hits != nil {
				total += *rule.Hits
			}
		}
	}
	return total
}

func (s *DemoService) activeBlocksLocked() []changes.ActiveBlock {
	order := make([]string, 0)
	groups := make(map[string]*changes.ActiveBlock)
	for _, chain := range changes.ChainNames {
		cs := s.state.Firewall[chain]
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
					GroupID:   groupId,
					IP:        derefStr(rule.Source),
					Reason:    blockedReasonPrefix.ReplaceAllString(rule.Description, ""),
					CreatedAt: rule.CreatedAt,
					Rules:     []changes.ChainRuleRef{},
				}
				groups[groupId] = block
				order = append(order, groupId)
			}
			block.Rules = append(block.Rules, changes.ChainRuleRef{Chain: chain, ID: rule.ID})
			if rule.CreatedAt != nil && (block.CreatedAt == nil || *rule.CreatedAt < *block.CreatedAt) {
				block.CreatedAt = rule.CreatedAt
			}
		}
	}
	blocks := make([]changes.ActiveBlock, 0, len(order))
	for _, id := range order {
		block := groups[id]
		covered := map[string]bool{}
		for _, ref := range block.Rules {
			covered[ref.Chain] = true
		}
		var missing []string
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
	sort.SliceStable(blocks, func(i, j int) bool {
		return derefInt64(blocks[i].CreatedAt) > derefInt64(blocks[j].CreatedAt)
	})
	return blocks
}

func (s *DemoService) buildControlsLocked() []changes.SecurityControl {
	forward := s.state.Firewall[changes.ChainForward]
	input := s.state.Firewall[changes.ChainInput]
	forwardDefault, inputDefault := "accept", "accept"
	var forwardRules, isolated int
	if forward != nil {
		forwardDefault = forward.DefaultAction
		for _, rule := range forward.Rules {
			if rule.Enabled && derefStr(rule.ManagedBy) == "client" {
				forwardRules++
			}
		}
		isolated = forwardRules
	}
	if input != nil {
		inputDefault = input.DefaultAction
	}
	isDrop := func(action string) bool { return action == "drop" || action == "reject" }
	boundaryOn := isDrop(forwardDefault) && isDrop(inputDefault)
	loggingRules := 0
	for _, chain := range changes.ChainNames {
		cs := s.state.Firewall[chain]
		if cs == nil {
			continue
		}
		for _, rule := range cs.Rules {
			if rule.Enabled && rule.Log {
				loggingRules++
			}
		}
	}
	status := func(active bool) string {
		if active {
			return "active"
		}
		return "inactive"
	}
	isolationDetail := "通过转发链 drop 规则即时生效"
	if isolated > 0 {
		isolationDetail = fmt.Sprintf("%d 条隔离规则正在生效", isolated)
	}
	return []changes.SecurityControl{
		{ID: "boundary", Label: "边界访问控制", Detail: fmt.Sprintf("转发链默认 %s · 入站链默认 %s", forwardDefault, inputDefault), Status: status(boundaryOn)},
		{ID: "logging", Label: "规则命中日志", Detail: fmt.Sprintf("%d 条规则开启 log 记录", loggingRules), Status: status(loggingRules > 0)},
		{ID: "intel", Label: "威胁情报匹配", Detail: "已加载 128,460 条 IOC（演示情报源）", Status: "active"},
		{ID: "ips", Label: "入侵防御签名", Detail: "28,412 条签名 · 告警模式", Status: "monitoring"},
		{ID: "baseline", Label: "异常流量基线", Detail: fmt.Sprintf("已学习 %d 台终端 · 7 天窗口", len(s.state.Clients)), Status: "monitoring"},
		{ID: "isolation", Label: "终端隔离", Detail: isolationDetail, Status: "active"},
	}
}

// Overview implements GET /api/overview.
func (s *DemoService) Overview(ctx context.Context, rangeStr string) (*OverviewData, error) {
	if rangeStr != "1h" {
		rangeStr = "24h"
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := s.nowMs()
	series := BuildTrafficSeries(rangeStr, now)
	down, up := TrafficAt(now)
	insights, _ := s.telemetry.Insights(ctx, "24h")
	activity, _ := s.telemetry.RecentActivity(ctx)
	topApps := make([]changes.AppUsage, 0, 5)
	for i, app := range insights.Apps {
		if i >= 5 {
			break
		}
		topApps = append(topApps, changes.AppUsage{App: app.Name, Category: app.Category, Bytes: float64(app.Bytes), Sessions: app.Sessions})
	}
	peakDown, peakUp := 0.0, 0.0
	for i, point := range series {
		if i == 0 || point.Down > peakDown {
			peakDown = point.Down
		}
		if i == 0 || point.Up > peakUp {
			peakUp = point.Up
		}
	}
	online := 0
	for _, client := range s.state.Clients {
		if client.Online {
			online++
		}
	}
	events := cloneJSON(s.state.SecurityEvents)
	sort.SliceStable(events, func(i, j int) bool { return events[i].Ts > events[j].Ts })
	if len(events) > 4 {
		events = events[:4]
	}
	return &OverviewData{
		Mode: changes.ModeDemo, GeneratedAt: now,
		Router: s.routerMetaLocked(now),
		Traffic: TrafficData{
			Range: rangeStr, Down: down, Up: up, Series: series, PeakDown: peakDown, PeakUp: peakUp,
		},
		Stats: OverviewStats{
			OnlineClients:  changes.Ptr(int64(online)),
			TotalClients:   changes.Ptr(int64(len(s.state.Clients))),
			ActiveSessions: changes.Ptr(int64(activity.ActiveSessions)),
			BlockedToday:   changes.Ptr(s.blockedTotalLocked()),
		},
		Health: demoHealth(healthAt(now)), Interfaces: s.decorateInterfacesLocked(now), TopApps: topApps, RecentEvents: events,
		Collector: CollectorInfo{Netflow: s.netflowPort != nil, HTTPIngest: s.httpIngest},
	}, nil
}

// Interfaces implements GET /api/interfaces.
func (s *DemoService) Interfaces(ctx context.Context) ([]InterfaceInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.decorateInterfacesLocked(s.nowMs()), nil
}

// Routes implements GET /api/routes. Demo routes are simulated; no kernel
// routing table exists, so kernelRoutes stays empty and routeTableAvailable is
// false.
func (s *DemoService) Routes(ctx context.Context) (*RouteData, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return &RouteData{
		Mode: changes.ModeDemo, Routes: cloneJSON(s.state.Routes),
		KernelRoutes: []KernelRoute{}, KernelRouteErrors: []string{},
	}, nil
}

// Firewall implements GET /api/firewall.
func (s *DemoService) Firewall(ctx context.Context) (*FirewallData, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	chains := cloneJSON(s.state.Firewall)
	totalHits := int64(0)
	activeRules := int64(0)
	for _, name := range changes.ChainNames {
		cs := chains[name]
		if cs == nil {
			continue
		}
		for _, rule := range cs.Rules {
			if rule.Enabled {
				activeRules++
			}
			if rule.Hits != nil {
				totalHits += *rule.Hits
			}
		}
	}
	activity, _ := s.telemetry.RecentActivity(ctx)
	aliases := cloneJSON(s.state.FirewallAliases)
	if aliases == nil {
		aliases = []changes.FirewallAlias{}
	}
	for i := range aliases {
		usedBy := 0
		for _, name := range changes.ChainNames {
			cs := chains[name]
			if cs == nil {
				continue
			}
			for _, rule := range cs.Rules {
				for _, ref := range []*changes.FirewallAliasRef{rule.SourceGroup, rule.DestinationGroup, rule.SourcePortGroup, rule.DestinationPortGroup} {
					if ref != nil && ref.Name == aliases[i].Name {
						usedBy++
						break
					}
				}
			}
		}
		aliases[i].UsedBy = usedBy
	}
	activeSessions := int64(activity.ActiveSessions)
	return &FirewallData{
		Mode: changes.ModeDemo, Chains: chains, Aliases: aliases,
		BlockedToday: changes.Ptr(s.blockedTotalLocked()),
		TotalHits:    changes.Ptr(totalHits),
		Stateful: &changes.StatefulCounts{
			Established: 1240 + activeSessions*17,
			Related:     86 + activeRules*4,
			Invalid:     42,
		},
	}, nil
}

// Nat implements GET /api/nat.
func (s *DemoService) Nat(ctx context.Context) (*NatData, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return &NatData{
		Mode: changes.ModeDemo, Rules: cloneJSON(s.state.Nat.Rules), Masquerade: s.state.Nat.Masquerade,
		SourceRules: []changes.SourceNatRule{}, SourceReadOnly: false,
		SourceSummary: summarizeSourceNat(nil),
	}, nil
}

// Clients implements GET /api/clients.
func (s *DemoService) Clients(ctx context.Context) (*ClientData, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	quarantined := quarantinedClientIDs(s.state.Firewall)
	clients := make([]ClientDevice, 0, len(s.state.Clients))
	for _, client := range cloneJSON(s.state.Clients) {
		clients = append(clients, demoClient(client))
	}
	return &ClientData{Mode: changes.ModeDemo, Clients: clients, QuarantinedIDs: quarantined}, nil
}

// DHCP implements GET /api/dhcp. Demo data is simulated, so leaseSummary is
// nil (no real Kea observation exists).
func (s *DemoService) DHCP(ctx context.Context) (*DhcpData, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	upstreams := cloneJSON(s.state.Dhcp.DNSUpstreams)
	converted := make([]DnsUpstream, 0, len(upstreams))
	for _, upstream := range upstreams {
		converted = append(converted, demoDNSUpstream(upstream))
	}
	hostMappings := cloneJSON(s.state.Dhcp.HostMappings)
	if hostMappings == nil {
		hostMappings = []changes.StaticHostMapping{}
	}
	return &DhcpData{
		DhcpData: changes.DhcpData{
			Mode:         changes.ModeDemo,
			Pools:        cloneJSON(s.state.Dhcp.Pools),
			Leases:       cloneJSON(s.state.Dhcp.Leases),
			Reservations: cloneJSON(s.state.Dhcp.Reservations),
			HostMappings: hostMappings,
		},
		DNSUpstreams: converted,
	}, nil
}

// WireGuard implements GET /api/vpn/wireguard.
func (s *DemoService) WireGuard(ctx context.Context) (*WireGuardData, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	interfaces := cloneJSON(s.state.WireguardInterfaces)
	if interfaces == nil {
		interfaces = []changes.WireGuardInterface{}
	}
	for i := range interfaces {
		peers := interfaces[i].Peers
		if peers == nil {
			peers = []changes.WireGuardPeer{}
		}
		sort.SliceStable(peers, func(a, b int) bool { return peers[a].Name < peers[b].Name })
		interfaces[i].Peers = peers
	}
	sort.SliceStable(interfaces, func(a, b int) bool { return interfaces[a].Name < interfaces[b].Name })
	return &WireGuardData{Mode: changes.ModeDemo, Interfaces: interfaces, Notices: []string{}}, nil
}

// Security implements GET /api/security.
func (s *DemoService) Security(ctx context.Context) (*SecurityData, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	events := cloneJSON(s.state.SecurityEvents)
	sort.SliceStable(events, func(i, j int) bool { return events[i].Ts > events[j].Ts })
	blocks := s.activeBlocksLocked()
	controls := s.buildControlsLocked()
	forward := s.state.Firewall[changes.ChainForward]
	input := s.state.Firewall[changes.ChainInput]
	isDrop := func(action string) bool { return action == "drop" || action == "reject" }
	forwardDrop := forward != nil && isDrop(forward.DefaultAction)
	inputDrop := input != nil && isDrop(input.DefaultAction)
	score := 70 + 2
	if forwardDrop {
		score += 8
	}
	if inputDrop {
		score += 5
	}
	if len(controls) > 1 && controls[1].Status == "active" {
		score += 4
	}
	if len(blocks) > 0 {
		score += 3
	}
	if score > 98 {
		score = 98
	}
	blocked, blockedCount := int64(0), int64(0)
	for _, event := range events {
		if event.Action == "blocked" {
			blocked++
		}
		if !event.Resolved {
			blockedCount++
		}
	}
	return &SecurityData{
		Mode: changes.ModeDemo, Score: changes.Ptr(score),
		Stats: SecurityStats{
			EventsToday: int64(len(events)), Blocked: blocked, Unresolved: blockedCount, BlockedSources: int64(len(blocks)),
		},
		Events: events, ActiveBlocks: blocks, Controls: controls,
	}, nil
}

// System implements GET /api/system.
func (s *DemoService) System(ctx context.Context) (*SystemData, error) {
	now := s.nowMs()
	settings, _ := s.telemetry.Settings(ctx)
	netflowEnabled := s.netflowPort != nil
	auditLogs, err := countAuditLogs(ctx, s.db)
	if err != nil {
		return nil, err
	}
	flowRecords, _ := s.telemetry.CountFlows(ctx)
	collectorDetail := "演示流生成器"
	if netflowEnabled {
		collectorDetail = fmt.Sprintf("演示生成器 + NetFlow v5 UDP :%d", *s.netflowPort)
	} else if s.httpIngest {
		collectorDetail = "演示生成器 + HTTP 流记录接入"
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var pools, upstreams int
	if s.state.Dhcp.Pools != nil {
		pools = len(s.state.Dhcp.Pools)
	}
	if s.state.Dhcp.DNSUpstreams != nil {
		upstreams = len(s.state.Dhcp.DNSUpstreams)
	}
	return &SystemData{
		Mode:   changes.ModeDemo,
		Router: s.routerMetaLocked(now),
		Health: demoHealth(healthAt(now)),
		Services: []ServiceStatus{
			{Name: "vyos-api", Label: "VyOS HTTP API", Status: "running", Detail: "本地演示适配器 · 不连接真实设备"},
			{Name: "ssh", Label: "SSH 管理", Status: "running", Detail: "tcp/22 · 仅办公网可访问"},
			{Name: "dhcp", Label: "DHCP 服务", Status: "running", Detail: fmt.Sprintf("%d 个地址池", pools)},
			{Name: "dns", Label: "DNS 转发", Status: "running", Detail: fmt.Sprintf("%d 个上游", upstreams)},
			{Name: "flow-collector", Label: "流量审计采集", Status: "running", Detail: collectorDetail},
			{Name: "config", Label: "配置保存", Status: "running", Detail: "确认保留后自动保存运行配置"},
		},
		Storage: StorageInfo{
			FlowRecords: flowRecords, AuditLogs: auditLogs, RetentionDays: settings.RetentionDays,
			NetflowPort: s.netflowPort, HTTPIngestEnabled: s.httpIngest, ConfirmSeconds: s.confirmSeconds, APIEndpoint: nil,
		},
	}, nil
}

func countAuditLogs(ctx context.Context, db *sql.DB) (int64, error) {
	var n int64
	err := db.QueryRowContext(ctx, `SELECT COUNT(*) AS n FROM audit_log`).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return n, err
}

func formatOp(op changes.VyosOp) string {
	if op.Op == "set" {
		line := "set " + strings.Join(op.Path, " ")
		if op.Value != nil {
			line += " '" + *op.Value + "'"
		}
		return line
	}
	return "delete " + strings.Join(op.Path, " ")
}

func appendActionOps(lines []string, action changes.Action) []string {
	ops, err := changes.OperationsForAction(action, changes.OperationDialect{})
	if err != nil {
		return lines
	}
	for _, op := range ops {
		lines = append(lines, formatOp(op))
	}
	return lines
}

// ConfigText implements GET /api/config/running for the demo router.
func (s *DemoService) ConfigText(ctx context.Context) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	state := s.state
	lines := []string{"# Vantage 运行配置预览（演示模式，由当前运行状态生成）"}
	lines = append(lines, fmt.Sprintf("set system host-name '%s'", state.Router.Hostname))
	for _, iface := range state.Interfaces {
		base := fmt.Sprintf("interfaces %s %s", iface.Type, iface.Name)
		for _, address := range iface.Addresses {
			lines = append(lines, fmt.Sprintf("set %s address '%s'", base, address))
		}
		if iface.Description != "" {
			lines = append(lines, fmt.Sprintf("set %s description '%s'", base, iface.Description))
		}
		if !iface.AdminUp {
			lines = append(lines, fmt.Sprintf("set %s disable", base))
		}
	}
	for _, chain := range changes.ChainNames {
		cs := state.Firewall[chain]
		if cs == nil {
			continue
		}
		lines = append(lines, fmt.Sprintf("set firewall ipv4 %s filter default-action '%s'", chain, cs.DefaultAction))
		for _, rule := range cs.Rules {
			action := changes.NewAction(changes.ActFirewallRuleAdd, changes.FirewallRuleAddPayload{
				Rule: changes.ActionFirewallRule{FirewallRule: cloneJSON(rule), Chain: chain},
			})
			lines = appendActionOps(lines, action)
		}
	}
	for _, route := range state.Routes {
		lines = appendActionOps(lines, changes.NewAction(changes.ActRouteAdd, changes.RoutePayload{Route: route}))
	}
	for _, rule := range state.Nat.Rules {
		lines = appendActionOps(lines, changes.NewAction(changes.ActNatRuleAdd, changes.NatRulePayload{Rule: rule}))
	}
	if state.Nat.Masquerade.Enabled {
		lines = append(lines, "set nat source rule 100 translation address 'masquerade'")
		if name := derefStr(state.Nat.Masquerade.InterfaceName); name != "" {
			lines = append(lines, fmt.Sprintf("set nat source rule 100 outbound-interface name '%s'", name))
		}
	}
	for _, pool := range state.Dhcp.Pools {
		base := fmt.Sprintf("service dhcp-server shared-network-name %s subnet %s", pool.NetworkName, pool.Subnet)
		lines = append(lines, fmt.Sprintf("set %s default-router '%s'", base, pool.Gateway))
		lines = append(lines, fmt.Sprintf("set %s range %s start '%s'", base, pool.ID, pool.RangeStart))
		lines = append(lines, fmt.Sprintf("set %s range %s stop '%s'", base, pool.ID, pool.RangeEnd))
		lines = append(lines, fmt.Sprintf("set %s lease '%d'", base, pool.LeaseTimeSeconds))
		for _, dns := range pool.DNSServers {
			lines = append(lines, fmt.Sprintf("set %s name-server '%s'", base, dns))
		}
	}
	for _, reservation := range state.Dhcp.Reservations {
		lines = appendActionOps(lines, changes.NewAction(changes.ActDhcpReservationAdd, changes.DhcpReservationPayload{Reservation: reservation}))
	}
	return strings.Join(lines, "\n") + "\n", nil
}

// Search implements GET /api/search.
func (s *DemoService) Search(ctx context.Context, query string) (*SearchResults, error) {
	trimmed := strings.TrimSpace(query)
	needle := strings.ToLower(trimmed)
	results := &SearchResults{Clients: []SearchClient{}, Rules: []SearchRule{}, Routes: []SearchRoute{}, Flows: []SearchFlow{}}
	if needle == "" {
		return results, nil
	}
	s.mu.RLock()
	for _, client := range s.state.Clients {
		if len(results.Clients) >= 4 {
			break
		}
		haystack := []string{strings.ToLower(client.Name), strings.ToLower(client.IP), strings.ToLower(client.Mac), strings.ToLower(client.Hostname)}
		match := false
		for _, value := range haystack {
			if strings.Contains(value, needle) {
				match = true
				break
			}
		}
		if match {
			results.Clients = append(results.Clients, SearchClient{ID: client.ID, Name: client.Name, IP: client.IP, Online: client.Online})
		}
	}
	for _, chain := range changes.ChainNames {
		cs := s.state.Firewall[chain]
		if cs == nil {
			continue
		}
		for _, rule := range cs.Rules {
			if len(results.Rules) >= 6 {
				break
			}
			if strings.Contains("#"+strconv.Itoa(rule.ID), needle) || strings.Contains(strings.ToLower(rule.Description), needle) {
				results.Rules = append(results.Rules, SearchRule{Chain: chain, ID: rule.ID, Description: rule.Description, Action: rule.Action})
			}
		}
	}
	for _, route := range s.state.Routes {
		if len(results.Routes) >= 3 {
			break
		}
		if strings.Contains(strings.ToLower(route.Destination), needle) || strings.Contains(strings.ToLower(route.NextHop), needle) || strings.Contains(strings.ToLower(route.Description), needle) {
			results.Routes = append(results.Routes, SearchRoute{Destination: route.Destination, NextHop: route.NextHop})
		}
	}
	s.mu.RUnlock()

	page, _ := s.telemetry.QueryFlows(ctx, telemetry.FlowQuery{Range: "24h", Q: trimmed, PageSize: 4})
	for _, flow := range page.Items {
		target := flow.DstIP
		if flow.Domain != nil && *flow.Domain != "" {
			target = *flow.Domain
		}
		results.Flows = append(results.Flows, SearchFlow{ID: flow.ID, Ts: flow.Ts, Label: fmt.Sprintf("%s → %s · %s", flow.ClientName, target, flow.App)})
	}
	return results, nil
}

// Conntrack implements GET /api/audit/conntrack in demo mode.
func (s *DemoService) Conntrack(ctx context.Context) (*ConntrackData, error) {
	count := int64(4)
	max := int64(262144)
	return &ConntrackData{
		Mode:        changes.ModeDemo,
		Available:   true,
		Source:      "demo",
		Count:       &count,
		Max:         &max,
		CollectedAt: s.nowMs(),
		Items: []hostfacts.ConntrackEntry{
			{Family: "ipv4", Protocol: "tcp", State: "ESTABLISHED", SrcIP: "192.168.10.101", SrcPort: 54120, DstIP: "1.1.1.1", DstPort: 443, BytesOrig: 48200, BytesReply: 382400, PacketsOrig: 320, PacketsReply: 410, TTLSeconds: 431820, Assured: true},
			{Family: "ipv4", Protocol: "udp", State: "ASSURED", SrcIP: "192.168.10.105", SrcPort: 51820, DstIP: "198.51.100.14", DstPort: 51820, BytesOrig: 128400, BytesReply: 942100, PacketsOrig: 890, PacketsReply: 1024, TTLSeconds: 175, Assured: true},
			{Family: "ipv4", Protocol: "tcp", State: "ESTABLISHED", SrcIP: "192.168.10.108", SrcPort: 49200, DstIP: "140.82.121.4", DstPort: 443, BytesOrig: 14200, BytesReply: 62800, PacketsOrig: 88, PacketsReply: 112, TTLSeconds: 431910, Assured: true},
			{Family: "ipv4", Protocol: "udp", State: "ASSURED", SrcIP: "192.168.10.101", SrcPort: 60112, DstIP: "223.5.5.5", DstPort: 53, BytesOrig: 420, BytesReply: 980, PacketsOrig: 4, PacketsReply: 4, TTLSeconds: 28, Assured: true},
		},
	}, nil
}

// PrepareChange implements changes.Router. It reads the current demo state
// without mutating it.
func (s *DemoService) PrepareChange(ctx context.Context, input json.RawMessage) (*changes.PreparedChange, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	state := s.state
	now := s.nowMs()
	prepareCtx := changes.PrepareContext{
		Mode:            changes.ModeDemo,
		Interfaces:      state.Interfaces,
		InterfaceGuard:  demoInterfaceGuard(state),
		Firewall:        state.Firewall,
		FirewallAliases: state.FirewallAliases,
		NatRules:        state.Nat.Rules,
		Routes:          state.Routes,
		Clients:         state.Clients,
		DHCP: changes.PrepareDHCP{
			Pools:        state.Dhcp.Pools,
			Leases:       state.Dhcp.Leases,
			Reservations: state.Dhcp.Reservations,
			HostMappings: state.Dhcp.HostMappings,
		},
		WireGuard: &WireGuardData{Mode: changes.ModeDemo, Interfaces: state.WireguardInterfaces, Notices: []string{}},
	}
	return changes.PrepareChange(prepareCtx, input, now)
}

// ApplyChange implements changes.Router. The change is applied to an in-memory
// draft only; the pre-change state snapshot is returned for rollback.
func (s *DemoService) ApplyChange(ctx context.Context, change *changes.StoredChange) (changes.ApplyResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := json.Marshal(s.state)
	if err != nil {
		return changes.ApplyResult{}, err
	}
	snapshot := string(raw)
	draft := cloneJSON(s.state)
	if err := applyDemoAction(draft, change.Action); err != nil {
		return changes.ApplyResult{}, err
	}
	s.state = draft
	return changes.ApplyResult{Snapshot: &snapshot}, nil
}

// ConfirmChange implements changes.Router: the demo commits by persisting state.
func (s *DemoService) ConfirmChange(ctx context.Context, change *changes.StoredChange) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.persistLocked(); err != nil {
		return nil, err
	}
	return []string{}, nil
}

// RevertChange implements changes.Router: the demo restores the snapshot.
func (s *DemoService) RevertChange(ctx context.Context, change *changes.StoredChange, snapshot *string) error {
	if snapshot == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var restored DemoState
	if err := json.Unmarshal([]byte(*snapshot), &restored); err != nil {
		return changes.NewAppError(500, "REVERT_FAILED", "无法恢复演示状态快照。")
	}
	s.state = &restored
	return s.persistLocked()
}

// ResolveEvent implements POST /api/security/events/:id/resolve.
func (s *DemoService) ResolveEvent(ctx context.Context, id string, resolved bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.SecurityEvents {
		if s.state.SecurityEvents[i].ID == id {
			s.state.SecurityEvents[i].Resolved = resolved
			return s.persistLocked()
		}
	}
	return changes.NewAppError(404, "NOT_FOUND", "未找到该安全事件。")
}

// applyDemoAction mutates a draft demo state according to the stored action.
func applyDemoAction(state *DemoState, action changes.Action) error {
	switch action.Type {
	case changes.ActFirewallRuleAdd, changes.ActClientBlock:
		var rule changes.ActionFirewallRule
		if action.Type == changes.ActClientBlock {
			var p changes.ClientBlockPayload
			if err := action.Decode(&p); err != nil {
				return err
			}
			rule = p.Rule
		} else {
			var p changes.FirewallRuleAddPayload
			if err := action.Decode(&p); err != nil {
				return err
			}
			rule = p.Rule
		}
		cs := state.Firewall[rule.Chain]
		if cs == nil {
			return changes.Errorf(409, "RULE_MISSING", "目标规则链不存在，配置可能已被其他管理员修改。")
		}
		if action.Type == changes.ActClientBlock && rule.Family == changes.FirewallFamilyIPv6 {
			if cs.IPv6 == nil {
				return changes.Errorf(409, "IPV6_UNSUPPORTED", "当前环境不支持 IPv6 防火墙写入。")
			}
			cs.IPv6.Rules = append(cs.IPv6.Rules, cloneJSON(rule.FirewallRule))
			sort.SliceStable(cs.IPv6.Rules, func(i, j int) bool { return cs.IPv6.Rules[i].ID < cs.IPv6.Rules[j].ID })
			break
		}
		cs.Rules = append(cs.Rules, cloneJSON(rule.FirewallRule))
		sort.SliceStable(cs.Rules, func(i, j int) bool { return cs.Rules[i].ID < cs.Rules[j].ID })
	case changes.ActFirewallRuleEdit:
		var p changes.FirewallRuleEditPayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		cs := state.Firewall[p.Rule.Chain]
		if cs != nil {
			for i := range cs.Rules {
				if cs.Rules[i].ID == p.Rule.ID {
					cs.Rules[i] = cloneJSON(p.Rule.FirewallRule)
					sort.SliceStable(cs.Rules, func(a, b int) bool { return cs.Rules[a].ID < cs.Rules[b].ID })
					return nil
				}
			}
		}
		return changes.NewAppError(409, "RULE_MISSING", "目标规则已不存在，配置可能已被其他管理员修改。")
	case changes.ActFirewallDefaultSet:
		var p changes.FirewallDefaultPayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		if cs := state.Firewall[p.Chain]; cs != nil {
			cs.DefaultAction = p.DefaultAction
		}
	case changes.ActFirewallAliasAdd:
		var p changes.FirewallAliasPayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		state.FirewallAliases = append(state.FirewallAliases, cloneJSON(p.Alias))
		sort.SliceStable(state.FirewallAliases, func(i, j int) bool { return state.FirewallAliases[i].Name < state.FirewallAliases[j].Name })
	case changes.ActFirewallAliasUpdate:
		var p changes.FirewallAliasUpdatePayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		for i := range state.FirewallAliases {
			if state.FirewallAliases[i].Name == p.Alias.Name {
				state.FirewallAliases[i] = cloneJSON(p.Alias)
				return nil
			}
		}
		return changes.NewAppError(409, "ALIAS_MISSING", "目标防火墙对象已不存在。")
	case changes.ActFirewallAliasDelete:
		var p changes.FirewallAliasPayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		filtered := make([]changes.FirewallAlias, 0, len(state.FirewallAliases))
		for _, alias := range state.FirewallAliases {
			if alias.Name != p.Alias.Name {
				filtered = append(filtered, alias)
			}
		}
		state.FirewallAliases = filtered
	case changes.ActFirewallRuleToggle:
		var p changes.FirewallRuleTogglePayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		cs := state.Firewall[p.Chain]
		if cs != nil {
			for i := range cs.Rules {
				if cs.Rules[i].ID == p.ID {
					cs.Rules[i].Enabled = p.Enabled
					return nil
				}
			}
		}
		return changes.NewAppError(409, "RULE_MISSING", "目标规则已不存在，配置可能已被其他管理员修改。")
	case changes.ActFirewallRuleDelete, changes.ActClientUnblock:
		refs := []changes.ClientRuleRef{}
		if action.Type == changes.ActFirewallRuleDelete {
			var p changes.FirewallRuleDeletePayload
			if err := action.Decode(&p); err != nil {
				return err
			}
			refs = append(refs, changes.ClientRuleRef{Chain: p.Chain, ID: p.ID, Family: changes.FirewallFamilyIPv4})
		} else {
			var p changes.ClientUnblockPayload
			if err := action.Decode(&p); err != nil {
				return err
			}
			if len(p.Rules) > 0 {
				refs = append(refs, p.Rules...)
			} else if p.RuleID > 0 {
				refs = append(refs, changes.ClientRuleRef{Chain: changes.ChainForward, ID: p.RuleID, Family: changes.FirewallFamilyIPv4})
			}
		}
		for _, ref := range refs {
			cs := state.Firewall[ref.Chain]
			if cs == nil {
				continue
			}
			target := &cs.Rules
			if ref.Family == changes.FirewallFamilyIPv6 {
				if cs.IPv6 == nil {
					continue
				}
				target = &cs.IPv6.Rules
			}
			filtered := make([]changes.FirewallRule, 0, len(*target))
			for _, rule := range *target {
				if rule.ID != ref.ID {
					filtered = append(filtered, rule)
				}
			}
			*target = filtered
		}
	case changes.ActNatRuleAdd:
		var p changes.NatRulePayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		state.Nat.Rules = append(state.Nat.Rules, cloneJSON(p.Rule))
		sort.SliceStable(state.Nat.Rules, func(i, j int) bool { return state.Nat.Rules[i].ID < state.Nat.Rules[j].ID })
	case changes.ActNatRuleToggle:
		var p changes.NatRuleTogglePayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		for i := range state.Nat.Rules {
			if state.Nat.Rules[i].ID == p.ID {
				state.Nat.Rules[i].Enabled = p.Enabled
				return nil
			}
		}
		return changes.NewAppError(409, "RULE_MISSING", "目标端口转发规则已不存在。")
	case changes.ActNatRuleDelete:
		var p changes.NatRuleDeletePayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		filtered := make([]changes.NatRule, 0, len(state.Nat.Rules))
		for _, rule := range state.Nat.Rules {
			if rule.ID != p.ID {
				filtered = append(filtered, rule)
			}
		}
		state.Nat.Rules = filtered
	case changes.ActRouteAdd:
		var p changes.RoutePayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		state.Routes = append(state.Routes, cloneJSON(p.Route))
	case changes.ActRouteToggle:
		var p changes.RouteTogglePayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		for i := range state.Routes {
			if state.Routes[i].Destination == p.Destination {
				state.Routes[i].Enabled = p.Enabled
				return nil
			}
		}
		return changes.NewAppError(409, "ROUTE_MISSING", "目标静态路由已不存在。")
	case changes.ActRouteDelete:
		var p changes.RouteDeletePayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		filtered := make([]changes.StaticRoute, 0, len(state.Routes))
		for _, route := range state.Routes {
			if route.Destination != p.Destination {
				filtered = append(filtered, route)
			}
		}
		state.Routes = filtered
	case changes.ActInterfaceDescSet:
		var p changes.InterfaceDescriptionPayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		for i := range state.Interfaces {
			if state.Interfaces[i].Name == p.Name {
				state.Interfaces[i].Description = p.Description
				return nil
			}
		}
		return changes.NewAppError(409, "INTERFACE_MISSING", "目标接口已不存在。")
	case changes.ActSecurityBlockSource:
		var p changes.SecurityBlockSourcePayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		for _, rule := range p.Rules {
			cs := state.Firewall[rule.Chain]
			if cs == nil {
				continue
			}
			cs.Rules = append(cs.Rules, cloneJSON(rule.FirewallRule))
			sort.SliceStable(cs.Rules, func(i, j int) bool { return cs.Rules[i].ID < cs.Rules[j].ID })
		}
	case changes.ActSecurityUnblock:
		var p changes.SecurityUnblockSourcePayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		for _, ref := range p.Rules {
			cs := state.Firewall[ref.Chain]
			if cs == nil {
				continue
			}
			filtered := make([]changes.FirewallRule, 0, len(cs.Rules))
			for _, rule := range cs.Rules {
				if rule.ID != ref.ID {
					filtered = append(filtered, rule)
				}
			}
			cs.Rules = filtered
		}
	case changes.ActDhcpReservationAdd:
		var p changes.DhcpReservationPayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		state.Dhcp.Reservations = append(state.Dhcp.Reservations, cloneJSON(p.Reservation))
		for i := range state.Dhcp.Leases {
			if state.Dhcp.Leases[i].IP == p.Reservation.IP {
				state.Dhcp.Leases[i].IsStatic = true
			}
		}
	case changes.ActDhcpReservationImport:
		var p changes.DhcpReservationImportPayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		for _, reservation := range p.Reservations {
			state.Dhcp.Reservations = append(state.Dhcp.Reservations, cloneJSON(reservation))
			for i := range state.Dhcp.Leases {
				if state.Dhcp.Leases[i].IP == reservation.IP {
					state.Dhcp.Leases[i].IsStatic = true
				}
			}
		}
	case changes.ActDhcpReservationUpdate:
		var p changes.DhcpReservationUpdatePayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		replaced := false
		for i := range state.Dhcp.Reservations {
			if state.Dhcp.Reservations[i].ID == p.Previous.ID {
				state.Dhcp.Reservations[i] = cloneJSON(p.Reservation)
				replaced = true
				break
			}
		}
		if !replaced {
			return changes.NewAppError(409, "RESERVATION_MISSING", "目标静态分配已不存在，配置可能已被其他管理员修改。")
		}
		for i := range state.Dhcp.Leases {
			if state.Dhcp.Leases[i].IP == p.Previous.IP && p.Previous.IP != p.Reservation.IP {
				state.Dhcp.Leases[i].IsStatic = false
			}
			if state.Dhcp.Leases[i].IP == p.Reservation.IP {
				state.Dhcp.Leases[i].IsStatic = true
			}
		}
	case changes.ActDhcpReservationDel:
		var p changes.DhcpReservationPayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		reservation := p.Reservation
		filtered := make([]changes.DhcpReservation, 0, len(state.Dhcp.Reservations))
		for _, item := range state.Dhcp.Reservations {
			if item.ID != reservation.ID {
				filtered = append(filtered, item)
			}
		}
		state.Dhcp.Reservations = filtered
		for i := range state.Dhcp.Leases {
			if state.Dhcp.Leases[i].IP == reservation.IP {
				state.Dhcp.Leases[i].IsStatic = false
			}
		}
	case changes.ActWireGuardPeerAdd:
		var p changes.WireGuardPeerPayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		iface := findWireGuardInterface(state, p.Interface)
		if iface == nil {
			return changes.NewAppError(409, "WIREGUARD_INTERFACE_MISSING", "目标 WireGuard 接口已不存在，配置可能已被其他管理员修改。")
		}
		for _, peer := range iface.Peers {
			if peer.Name == p.Peer.Name {
				return changes.Errorf(409, "WIREGUARD_PEER_EXISTS", "WireGuard 对等端 %s 已存在。", p.Peer.Name)
			}
		}
		for _, peer := range iface.Peers {
			if peer.PublicKey == p.Peer.PublicKey {
				return changes.NewAppError(409, "WIREGUARD_KEY_CONFLICT", "该公钥已被同一接口中的其他对等端使用。")
			}
		}
		iface.Peers = append(iface.Peers, cloneJSON(p.Peer))
		sort.SliceStable(iface.Peers, func(i, j int) bool { return iface.Peers[i].Name < iface.Peers[j].Name })
	case changes.ActWireGuardPeerEdit:
		var p changes.WireGuardPeerEditPayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		iface := findWireGuardInterface(state, p.Interface)
		if iface == nil {
			return changes.NewAppError(409, "WIREGUARD_INTERFACE_MISSING", "目标 WireGuard 接口已不存在，配置可能已被其他管理员修改。")
		}
		index := -1
		for i := range iface.Peers {
			if iface.Peers[i].Name == p.Peer.Name {
				index = i
				break
			}
		}
		if index < 0 {
			return changes.NewAppError(409, "WIREGUARD_PEER_MISSING", "目标 WireGuard 对等端已不存在，配置可能已被其他管理员修改。")
		}
		existing := iface.Peers[index]
		for i := range iface.Peers {
			if i != index && iface.Peers[i].PublicKey == p.Peer.PublicKey {
				return changes.NewAppError(409, "WIREGUARD_KEY_CONFLICT", "该公钥已被同一接口中的其他对等端使用。")
			}
		}
		next := cloneJSON(p.Peer)
		next.PresharedKeyConfigured = existing.PresharedKeyConfigured
		next.Enabled = existing.Enabled
		next.LatestHandshakeAt = existing.LatestHandshakeAt
		next.RxBytes = existing.RxBytes
		next.TxBytes = existing.TxBytes
		iface.Peers[index] = next
	case changes.ActWireGuardPeerDelete:
		var p changes.WireGuardPeerPayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		iface := findWireGuardInterface(state, p.Interface)
		if iface == nil {
			return changes.NewAppError(409, "WIREGUARD_INTERFACE_MISSING", "目标 WireGuard 接口已不存在，配置可能已被其他管理员修改。")
		}
		index := -1
		for i := range iface.Peers {
			if iface.Peers[i].Name == p.Peer.Name {
				index = i
				break
			}
		}
		if index < 0 {
			return changes.NewAppError(409, "WIREGUARD_PEER_MISSING", "目标 WireGuard 对等端已不存在，配置可能已被其他管理员修改。")
		}
		iface.Peers = append(iface.Peers[:index], iface.Peers[index+1:]...)
	case changes.ActInterfaceAdminSet, changes.ActInterfaceVirtualCreate, changes.ActInterfaceVirtualDelete, changes.ActInterfaceBridgeMemberSet:
		return applyDemoInterfaceAction(state, action)
	case changes.ActDhcpPoolUpsert:
		var p changes.DhcpPoolUpsertPayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		replaced := false
		for i := range state.Dhcp.Pools {
			if state.Dhcp.Pools[i].NetworkName == p.Pool.NetworkName && state.Dhcp.Pools[i].Subnet == p.Pool.Subnet {
				state.Dhcp.Pools[i] = cloneJSON(p.Pool)
				replaced = true
				break
			}
		}
		if !replaced {
			state.Dhcp.Pools = append(state.Dhcp.Pools, cloneJSON(p.Pool))
		}
	case changes.ActDhcpPoolDelete:
		var p changes.DhcpPoolDeletePayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		kept := state.Dhcp.Pools[:0]
		for _, pool := range state.Dhcp.Pools {
			if pool.NetworkName == p.Pool.NetworkName && pool.Subnet == p.Pool.Subnet {
				continue
			}
			kept = append(kept, pool)
		}
		state.Dhcp.Pools = kept
	case changes.ActDnsHostMappingUpsert:
		var p changes.DnsHostMappingUpsertPayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		replaced := false
		for i := range state.Dhcp.HostMappings {
			if strings.EqualFold(state.Dhcp.HostMappings[i].Hostname, p.Mapping.Hostname) {
				state.Dhcp.HostMappings[i] = cloneJSON(p.Mapping)
				replaced = true
				break
			}
		}
		if !replaced {
			state.Dhcp.HostMappings = append(state.Dhcp.HostMappings, cloneJSON(p.Mapping))
		}
	case changes.ActDnsHostMappingDelete:
		var p changes.DnsHostMappingDeletePayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		kept := make([]changes.StaticHostMapping, 0, len(state.Dhcp.HostMappings))
		for _, m := range state.Dhcp.HostMappings {
			if strings.EqualFold(m.Hostname, p.Mapping.Hostname) {
				continue
			}
			kept = append(kept, m)
		}
		state.Dhcp.HostMappings = kept
	case changes.ActFirewallRuleSwap:
		var p changes.FirewallRuleSwapPayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		cs := state.Firewall[p.Chain]
		if cs == nil {
			return changes.NewAppError(409, "RULE_MISSING", "目标规则链不存在。")
		}
		targetSlice := &cs.Rules
		if p.Family == changes.FirewallFamilyIPv6 && cs.IPv6 != nil {
			targetSlice = &cs.IPv6.Rules
		}
		for i := range *targetSlice {
			if (*targetSlice)[i].ID == p.FirstID {
				(*targetSlice)[i] = cloneJSON(p.NewFirst)
			} else if (*targetSlice)[i].ID == p.SecondID {
				(*targetSlice)[i] = cloneJSON(p.NewSec)
			}
		}
		sort.SliceStable(*targetSlice, func(i, j int) bool { return (*targetSlice)[i].ID < (*targetSlice)[j].ID })
	case changes.ActNatPortForwardWizard:
		var p changes.NatPortForwardWizardPayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		state.Nat.Rules = append(state.Nat.Rules, cloneJSON(p.Rule))
		sort.SliceStable(state.Nat.Rules, func(i, j int) bool { return state.Nat.Rules[i].ID < state.Nat.Rules[j].ID })
		if p.FirewallRule != nil {
			if cs := state.Firewall[p.FirewallRule.Chain]; cs != nil {
				cs.Rules = append(cs.Rules, cloneJSON(p.FirewallRule.FirewallRule))
				sort.SliceStable(cs.Rules, func(i, j int) bool { return cs.Rules[i].ID < cs.Rules[j].ID })
			}
		}
	default:
		return changes.Errorf(400, "UNSUPPORTED_CHANGE", "不支持的变更类型：%s", action.Type)
	}
	return nil
}

func findWireGuardInterface(state *DemoState, name string) *changes.WireGuardInterface {
	for i := range state.WireguardInterfaces {
		if state.WireguardInterfaces[i].Name == name {
			return &state.WireguardInterfaces[i]
		}
	}
	return nil
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func derefInt64(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}
