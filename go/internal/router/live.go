package router

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"vantage/internal/changes"
	"vantage/internal/hostfacts"
	"vantage/internal/redact"
	"vantage/internal/telemetry"
)

// LiveOptions configures the VyOS-backed live router service.
type LiveOptions struct {
	APIURL         string
	APIKey         string
	TLSInsecure    bool
	AllowHTTP      bool
	TimeoutMs      int
	Version        string
	Site           string
	ConfirmSeconds int
	NetflowPort    *int
	HTTPIngest     bool
	Telemetry      Telemetry
	Now            func() time.Time
	// Client may inject a prebuilt VyOS API client (tests); otherwise one is
	// constructed from APIURL/APIKey/transport options.
	Client *VyosClient
	// Guard, when set, routes live apply/confirm/rollback through guardd.
	Guard GuardClient
	// Secrets provides read-only encrypted Vault resolution for guarded PPPoE creates.
	Secrets SecretStore
	// Backend overrides the live mutation backend entirely (tests).
	Backend LiveChangeBackend
	// DB is the application database used for audit-log counts in /api/system.
	DB *sql.DB
	// Facts, when set, supplies read-only host runtime observations
	// (*hostfacts.Collector in production, fakes in tests). When nil the live
	// API reports the configuration view only and marks runtime data unknown.
	Facts FactsProvider
	// FactsTTL / FactsTimeout bound the hostfacts cache and collection. Zero
	// selects the defaults (2s cache, 4s hard timeout).
	FactsTTL     time.Duration
	FactsTimeout time.Duration
	// DNSProbe overrides the active resolution probe used for configured DNS
	// upstreams (tests). The default sends a real query to the upstream.
	DNSProbe        DNSProbeFunc
	DNSProbeTimeout time.Duration
	DNSProbeTTL     time.Duration
	DNSProbeHost    string
}

// LiveService reads router state from the VyOS HTTP API and performs changes
// through a LiveChangeBackend (guardd when configured, direct API otherwise).
type LiveService struct {
	apiURL         string
	site           string
	confirmSeconds int
	netflowPort    *int
	httpIngest     bool
	telemetry      Telemetry
	now            func() time.Time
	client         *VyosClient
	secrets        SecretStore
	backend        LiveChangeBackend
	db             *sql.DB
	obs            *observability
	guardObs       PrivilegedObsProvider

	privObsMu    sync.Mutex
	privObsCache *hostfacts.PrivilegedSnapshot
	privObsAt    time.Time

	mu             sync.RWMutex
	cachedHostname string
	cachedVersion  string
}

// NewLiveService builds the live router service.
func NewLiveService(opts LiveOptions) (*LiveService, error) {
	client := opts.Client
	if client == nil {
		built, err := NewVyosClient(VyosClientOptions{
			BaseURL: opts.APIURL, APIKey: opts.APIKey, TimeoutMs: opts.TimeoutMs,
			TLSInsecure: opts.TLSInsecure, AllowHTTP: opts.AllowHTTP,
		})
		if err != nil {
			return nil, err
		}
		client = built
	}
	confirmSeconds := opts.ConfirmSeconds
	if confirmSeconds <= 0 {
		confirmSeconds = 90
	}
	if confirmSeconds > 600 {
		confirmSeconds = 600
	}
	clock := opts.Now
	if clock == nil {
		clock = time.Now
	}
	s := &LiveService{
		apiURL: opts.APIURL, site: opts.Site, confirmSeconds: confirmSeconds,
		netflowPort: opts.NetflowPort, httpIngest: opts.HTTPIngest,
		telemetry: telemetryOrNoop(opts.Telemetry), now: clock,
		client: client, secrets: opts.Secrets, db: opts.DB, obs: newObservability(opts, clock),
		cachedHostname: "vyos", cachedVersion: opts.Version,
	}
	if priv, ok := opts.Guard.(PrivilegedObsProvider); ok && opts.Guard != nil {
		s.guardObs = priv
		s.obs.guardObs = priv
	}
	switch {
	case opts.Backend != nil:
		s.backend = opts.Backend
	case opts.Guard != nil:
		s.backend = &GuardBackend{Guard: opts.Guard, ResolveSecret: secretResolver(opts.Secrets)}
	default:
		s.backend = &DirectBackend{
			Client: client, ResolveSecret: secretResolver(opts.Secrets), ConfirmSeconds: confirmSeconds,
			Version: func(ctx context.Context) string {
				s.mu.RLock()
				defer s.mu.RUnlock()
				return s.cachedVersion
			},
		}
	}
	return s, nil
}

// Mode implements Service and changes.Router.
func (s *LiveService) Mode() string { return changes.ModeLive }

// RouterName returns the last observed router hostname.
func (s *LiveService) RouterName() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cachedHostname
}

func (s *LiveService) nowMs() int64 { return s.now().UnixMilli() }

func mapVyosError(err error) error {
	if err == nil {
		return nil
	}
	var appErr *changes.AppError
	if errors.As(err, &appErr) {
		return err
	}
	var apiErr *RouterAPIError
	if errors.As(err, &apiErr) {
		return changes.NewAppError(502, apiErr.Code, apiErr.Message)
	}
	return changes.NewAppError(502, "VYOS_API_ERROR", "VyOS API 调用失败："+err.Error())
}

func (s *LiveService) readConfig(ctx context.Context) (configMap, error) {
	config, err := s.client.ShowConfig(ctx, nil)
	if err != nil {
		return nil, mapVyosError(err)
	}
	return config, nil
}

func (s *LiveService) metaFrom(config configMap, info VyosInfo) (hostname, version string) {
	hostname = ""
	if h := asString(asObj(config["system"])["host-name"]); h != nil {
		hostname = *h
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if hostname == "" {
		hostname = info.Hostname
	}
	if hostname == "" {
		hostname = s.cachedHostname
	}
	version = info.Version
	if version == "" {
		version = s.cachedVersion
	}
	s.cachedHostname = hostname
	s.cachedVersion = version
	return hostname, version
}

func (s *LiveService) routerMeta(config configMap, info VyosInfo, uptimeSeconds *int64) RouterMeta {
	hostname, version := s.metaFrom(config, info)
	timezone := "UTC"
	if tz := asString(asObj(config["system"])["time-zone"]); tz != nil && *tz != "" {
		timezone = *tz
	}
	return RouterMeta{Hostname: hostname, Version: version, Model: "VyOS Router", Site: s.site, Timezone: timezone, UptimeSeconds: uptimeSeconds}
}

// Overview implements GET /api/overview.
func (s *LiveService) Overview(ctx context.Context, rangeStr string) (*OverviewData, error) {
	if rangeStr != "1h" {
		rangeStr = "24h"
	}
	config, err := s.readConfig(ctx)
	if err != nil {
		return nil, err
	}
	snapshot, haveFacts, rates := s.obs.observe(ctx)
	info := s.client.Info(ctx)
	now := s.nowMs()
	traffic, _ := s.telemetry.TrafficSeries(ctx, rangeStr)
	insights, _ := s.telemetry.Insights(ctx, "24h")
	activity, _ := s.telemetry.RecentActivity(ctx)
	flowCount, _ := s.telemetry.CountFlows(ctx)
	hasFlowData := flowCount > 0

	series := make([]changes.TrafficPoint, 0, len(traffic.Series))
	for _, point := range traffic.Series {
		series = append(series, changes.TrafficPoint{T: point.T, Down: point.Down, Up: point.Up})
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
	topApps := make([]changes.AppUsage, 0, 5)
	for i, app := range insights.Apps {
		if i >= 5 {
			break
		}
		topApps = append(topApps, changes.AppUsage{App: app.Name, Category: app.Category, Bytes: float64(app.Bytes), Sessions: app.Sessions})
	}
	stats := OverviewStats{ActiveSessions: changes.Ptr(int64(0))}
	// Online clients come from the real endpoint merge (active Kea leases +
	// ARP/NDP neighbours) when either source was observed; otherwise the legacy
	// flow-derived statistic is used only when flow records exist.
	leaseObs := observeLeases(snapshot, haveFacts)
	endpointsObserved := haveFacts && (snapshot.Leases.Available || snapshot.Neighbors.Available)
	if endpointsObserved {
		stats.OnlineClients = changes.Ptr(int64(len(mergeEndpoints(leaseObs, snapshot, haveFacts))))
	}
	if hasFlowData {
		if !endpointsObserved {
			stats.OnlineClients = changes.Ptr(int64(activity.ActiveClients))
		}
		stats.ActiveSessions = changes.Ptr(int64(activity.ActiveSessions))
		stats.BlockedToday = changes.Ptr(insights.Totals.Blocked)
	}
	interfaces := mergeInterfaces(parseInterfaces(config), snapshot, haveFacts, rates)
	return &OverviewData{
		Mode: changes.ModeLive, GeneratedAt: now,
		Router: s.routerMeta(config, info, uptimeFromFacts(snapshot, haveFacts)),
		Traffic: TrafficData{
			Range: rangeStr, Down: traffic.Down, Up: traffic.Up, Series: series, PeakDown: peakDown, PeakUp: peakUp,
		},
		Stats: stats, Health: healthFromFacts(snapshot, haveFacts),
		Interfaces: decorateInterfaceConfig(interfaces, liveInterfaceGuard(config, interfaces, s.apiURL)),
		TopApps:    topApps, RecentEvents: []changes.SecurityEvent{},
		Collector: CollectorInfo{Netflow: s.netflowPort != nil, HTTPIngest: s.httpIngest},
	}, nil
}

// Interfaces implements GET /api/interfaces: VyOS configuration merged with
// the runtime state observed by hostfacts.
func (s *LiveService) Interfaces(ctx context.Context) ([]InterfaceInfo, error) {
	config, err := s.readConfig(ctx)
	if err != nil {
		return nil, err
	}
	snapshot, haveFacts, rates := s.obs.observe(ctx)
	interfaces := mergeInterfaces(parseInterfaces(config), snapshot, haveFacts, rates)
	return decorateInterfaceConfig(interfaces, liveInterfaceGuard(config, interfaces, s.apiURL)), nil
}

// Routes implements GET /api/routes: configured static routes (write model)
// plus the actual kernel routing table (read-only observation).
func (s *LiveService) Routes(ctx context.Context) (*RouteData, error) {
	config, err := s.readConfig(ctx)
	if err != nil {
		return nil, err
	}
	snapshot, haveFacts, _ := s.obs.observe(ctx)
	kernelRoutes, available, routeErrors := kernelRoutesFromFacts(snapshot, haveFacts)
	notices := []string{}
	if available {
		notices = append(notices, "静态路由来自配置；内核路由表为只读采集，含 IPv4/IPv6 默认、直连、静态与动态路由。")
		if len(routeErrors) > 0 {
			notices = append(notices, "部分内核路由表读取失败："+strings.Join(routeErrors, "；"))
		}
	} else {
		notices = append(notices, "静态路由来自配置；内核路由表未知。")
	}
	return &RouteData{
		Mode: changes.ModeLive, Routes: parseRoutes(config),
		KernelRoutes: kernelRoutes, RouteTableAvailable: available, KernelRouteErrors: routeErrors,
		Notices: notices,
	}, nil
}

// Firewall implements GET /api/firewall.
func (s *LiveService) Firewall(ctx context.Context) (*FirewallData, error) {
	config, err := s.readConfig(ctx)
	if err != nil {
		return nil, err
	}
	chains, parseNotices := parseFirewall(config)
	aliases := parseFirewallAliases(config)
	for i := range aliases {
		aliases[i].UsedBy = liveAliasUsageCount(chains, aliases[i].Name)
	}
	var blockedToday *int64
	if flows, _ := s.telemetry.CountFlows(ctx); flows > 0 {
		if insights, ierr := s.telemetry.Insights(ctx, "24h"); ierr == nil {
			blockedToday = changes.Ptr(insights.Totals.Blocked)
		}
	}
	notices := append(parseNotices, "规则来自 VyOS 配置；命中计数与连接状态需接入遥测数据。")
	return &FirewallData{
		Mode: changes.ModeLive, Chains: chains, Aliases: aliases,
		BlockedToday: blockedToday, TotalHits: nil, Stateful: nil, Notices: notices,
	}, nil
}

// Nat implements GET /api/nat.
func (s *LiveService) Nat(ctx context.Context) (*NatData, error) {
	config, err := s.readConfig(ctx)
	if err != nil {
		return nil, err
	}
	rules, masquerade := parseNat(config)
	sourceRules := parseSourceNatRules(config)
	sourceNotice := "source NAT 规则仅只读展示；本控制台只写目的 NAT（端口转发），不支持修改 source NAT。"
	if len(sourceRules) == 0 {
		sourceNotice = "未发现 source NAT 规则（只读）。"
	}
	return &NatData{
		Mode: changes.ModeLive, Rules: rules, Masquerade: masquerade,
		SourceRules: sourceRules, SourceReadOnly: true,
		SourceSummary: summarizeSourceNat(sourceRules),
		SourceNotice:  sourceNotice,
	}, nil
}

// Clients implements GET /api/clients. Live endpoints are the merge of active
// Kea leases and usable ARP/NDP neighbour entries; no offline history is
// fabricated. Quarantined ids come only from enabled rules carrying the V1
// managed client tag [VP:client:<id>].
func (s *LiveService) Clients(ctx context.Context) (*ClientData, error) {
	config, err := s.readConfig(ctx)
	if err != nil {
		return nil, err
	}
	snapshot, haveFacts, _ := s.obs.observe(ctx)
	leaseObs := observeLeases(snapshot, haveFacts)
	endpoints := mergeEndpoints(leaseObs, snapshot, haveFacts)
	chains, _ := parseFirewall(config)
	quarantined := quarantinedClientIDs(chains)
	leaseAvailable := haveFacts && snapshot.Leases.Available
	neighborAvailable := haveFacts && snapshot.Neighbors.Available
	notice := "终端来自 Kea 租约与 ARP/邻居表；在线仅表示存在租约或邻居表项，不代表可达。厂商、流量与离线历史暂无数据。"
	if !leaseAvailable && !neighborAvailable {
		notice = "暂无 Kea 租约或 ARP 邻居数据；可通过流量审计查看源地址。"
	}
	var collectedAt *int64
	if haveFacts && !snapshot.CollectedAt.IsZero() {
		ts := snapshot.CollectedAt.UnixMilli()
		collectedAt = &ts
	}
	return &ClientData{
		Mode: changes.ModeLive, Clients: endpoints, QuarantinedIDs: quarantined,
		LeaseDataAvailable: leaseAvailable, NeighborDataAvailable: neighborAvailable,
		CollectedAt: collectedAt,
		Notices:     []string{notice},
	}, nil
}

// DHCP implements GET /api/dhcp: configured pools/reservations/upstreams plus
// active Kea leases, bounded lease capacity and active DNS probe results.
func (s *LiveService) DHCP(ctx context.Context) (*DhcpData, error) {
	config, err := s.readConfig(ctx)
	if err != nil {
		return nil, err
	}
	snapshot, haveFacts, _ := s.obs.observe(ctx)
	parsed := parseDhcp(config)
	leaseObs := observeLeases(snapshot, haveFacts)
	dnsUpstreams := s.obs.enrichDNSUpstreams(ctx, parsed.DNSUpstreams)
	notice := "地址池、静态分配与 DNS 上游来自配置，活动租约来自 Kea；DNS 上游状态来自解析探测，失败或未探测时显示 down/unknown。"
	if !leaseObs.available {
		notice = "地址池、静态分配与 DNS 上游来自配置；Kea 租约数据暂无。"
	}
	return &DhcpData{
		DhcpData: changes.DhcpData{
			Mode: changes.ModeLive, Pools: parsed.Pools,
			Leases:       dhcpLeasesFromFacts(leaseObs.active, parsed.Pools, parsed.Reservations),
			Reservations: parsed.Reservations,
			HostMappings: parsed.HostMappings,
			Notices:      []string{notice},
		},
		DNSUpstreams: dnsUpstreams,
		LeaseSummary: leaseSummary(leaseObs, parsed.Pools),
	}, nil
}

// WireGuard implements GET /api/vpn/wireguard.
func (s *LiveService) WireGuard(ctx context.Context) (*WireGuardData, error) {
	config, err := s.readConfig(ctx)
	if err != nil {
		return nil, err
	}
	return parseWireGuard(config, changes.ModeLive), nil
}

// Security implements GET /api/security.
func (s *LiveService) Security(ctx context.Context) (*SecurityData, error) {
	config, err := s.readConfig(ctx)
	if err != nil {
		return nil, err
	}
	chains, _ := parseFirewall(config)
	blocks := activeBlocksFromChains(chains)
	loggingRules := 0
	for _, chain := range changes.ChainNames {
		cs := chains[chain]
		if cs == nil {
			continue
		}
		for _, rule := range cs.Rules {
			if rule.Enabled && rule.Log {
				loggingRules++
			}
		}
	}
	forwardDefault := "accept"
	if chains[changes.ChainForward] != nil {
		forwardDefault = chains[changes.ChainForward].DefaultAction
	}
	inputDefault := "accept"
	if chains[changes.ChainInput] != nil {
		inputDefault = chains[changes.ChainInput].DefaultAction
	}
	isDrop := func(action string) bool { return action == "drop" || action == "reject" }
	boundaryStatus := "inactive"
	if isDrop(forwardDefault) && isDrop(inputDefault) {
		boundaryStatus = "active"
	}
	loggingStatus := "inactive"
	if loggingRules > 0 {
		loggingStatus = "active"
	}
	flowCount, _ := s.telemetry.CountFlows(ctx)
	baselineDetail, baselineStatus := "尚未接入流记录", "unknown"
	if flowCount > 0 {
		baselineDetail, baselineStatus = "正在根据已接入的流记录建立基线", "monitoring"
	}
	events := []changes.SecurityEvent{}
	var score *int
	stats := SecurityStats{EventsToday: 0, Blocked: 0, Unresolved: 0, BlockedSources: int64(len(blocks))}
	loggingDetail := fmt.Sprintf("%d 条规则开启 log 记录", loggingRules)
	ipsDetail, ipsStatus := "需要接入 IDS / IPS 事件源", "unknown"
	notices := []string{"仅展示由本控制台创建的 [VP:sec:*] 封禁规则组；IDS/IPS 事件需接入独立事件源。"}

	if privSnap, ok := s.privilegedObs(ctx); ok && privSnap.FirewallLogs.Available {
		resolvedMap := loadResolvedSecurityEvents(ctx, s.db)
		builtEvents, eventsToday, blockedHits := buildFirewallLogEvents(privSnap.FirewallLogs.Items, resolvedMap, s.nowMs())
		events = builtEvents
		var unresolved int64
		for _, ev := range events {
			if !ev.Resolved {
				unresolved++
			}
		}
		stats.EventsToday = eventsToday
		stats.Blocked = blockedHits
		stats.Unresolved = unresolved
		computed := computeLiveSecurityScore(boundaryStatus == "active", loggingRules > 0 || blockedHits > 0, unresolved)
		score = &computed
		if blockedHits > 0 {
			loggingStatus = "active"
			loggingDetail = fmt.Sprintf("%d 条规则开启 log · 已捕获 %d 条内核拦截命中", loggingRules, blockedHits)
		} else {
			loggingDetail = fmt.Sprintf("%d 条规则开启 log · 内核日志通道已连通", loggingRules)
		}
		ipsStatus = "monitoring"
		ipsDetail = fmt.Sprintf("已接入内核防火墙日志（%d 条记录）", len(privSnap.FirewallLogs.Items))
		notices = []string{"已实时接入内核防火墙（journalctl）拦截日志；一键封禁将通过 [VP:sec:*] 规则组下发。"}
	}
	return &SecurityData{
		Mode: changes.ModeLive, Score: score,
		Stats:  stats,
		Events: events, ActiveBlocks: blocks,
		Controls: []changes.SecurityControl{
			{ID: "boundary", Label: "边界访问控制", Detail: fmt.Sprintf("转发链默认 %s · 入站链默认 %s", forwardDefault, inputDefault), Status: boundaryStatus},
			{ID: "logging", Label: "规则命中日志", Detail: loggingDetail, Status: loggingStatus},
			{ID: "intel", Label: "威胁情报匹配", Detail: "需要接入外部情报源", Status: "unknown"},
			{ID: "ips", Label: "入侵防御签名", Detail: ipsDetail, Status: ipsStatus},
			{ID: "baseline", Label: "异常流量基线", Detail: baselineDetail, Status: baselineStatus},
		},
		Notices: notices,
	}, nil
}

// System implements GET /api/system: host health/services come from hostfacts
// observations (or stay unknown), storage from the actual local counters, and
// DNS service state from the bounded active probe.
func (s *LiveService) System(ctx context.Context) (*SystemData, error) {
	config, err := s.readConfig(ctx)
	if err != nil {
		return nil, err
	}
	snapshot, haveFacts, _ := s.obs.observe(ctx)
	info := s.client.Info(ctx)
	settings, _ := s.telemetry.Settings(ctx)
	dhcp := parseDhcp(config)
	leaseObs := observeLeases(snapshot, haveFacts)
	auditLogs := int64(0)
	if s.db != nil {
		if counted, cerr := countAuditLogs(ctx, s.db); cerr == nil {
			auditLogs = counted
		}
	}
	flowCount, _ := s.telemetry.CountFlows(ctx)
	var apiEndpoint *string
	if s.apiURL != "" {
		if parsed, perr := url.Parse(s.apiURL); perr == nil && parsed.Scheme != "" && parsed.Host != "" {
			origin := parsed.Scheme + "://" + parsed.Host
			apiEndpoint = &origin
		}
	}
	apiDetail := "已连接"
	if apiEndpoint != nil {
		apiDetail = "HTTPS · " + *apiEndpoint
	}
	sshStatus, sshDetail := sshServiceStatus(snapshot, haveFacts)
	dhcpStatus, dhcpDetail := dhcpServiceStatusFromFacts(snapshot, haveFacts, len(dhcp.Pools), leaseObs.available)
	dnsUpstreams := s.obs.enrichDNSUpstreams(ctx, dhcp.DNSUpstreams)
	dnsStatus, dnsDetail := dnsServiceStatus(dnsUpstreams, len(dhcp.DNSUpstreams))
	collectorStatus := "stopped"
	collectorDetail := "未启用 NetFlow 或 HTTP 接入"
	if s.netflowPort != nil {
		collectorStatus, collectorDetail = "running", fmt.Sprintf("NetFlow v5 UDP :%d", *s.netflowPort)
	} else if s.httpIngest {
		collectorStatus, collectorDetail = "running", "HTTP 流记录接入已启用"
	}
	notices := []string{}
	if !haveFacts {
		notices = append(notices, "本机运行态不可用。")
	}
	confirmSeconds, _ := changes.ConfirmWindow(changes.ModeLive, s.confirmSeconds)
	return &SystemData{
		Mode: changes.ModeLive, Router: s.routerMeta(config, info, uptimeFromFacts(snapshot, haveFacts)),
		Health: healthFromFacts(snapshot, haveFacts),
		Services: []ServiceStatus{
			{Name: "vyos-api", Label: "VyOS HTTP API", Status: "running", Detail: apiDetail},
			{Name: "ssh", Label: "SSH 管理", Status: sshStatus, Detail: sshDetail},
			{Name: "dhcp", Label: "DHCP 服务", Status: dhcpStatus, Detail: dhcpDetail},
			{Name: "dns", Label: "DNS 转发", Status: dnsStatus, Detail: dnsDetail},
			{Name: "flow-collector", Label: "流量审计采集", Status: collectorStatus, Detail: collectorDetail},
			{Name: "config", Label: "配置保存", Status: "running", Detail: "确认保留后保存配置"},
		},
		Storage: StorageInfo{
			FlowRecords: flowCount, AuditLogs: auditLogs, RetentionDays: settings.RetentionDays,
			NetflowPort: s.netflowPort, HTTPIngestEnabled: s.httpIngest, ConfirmSeconds: confirmSeconds, APIEndpoint: apiEndpoint,
		},
		Notices: notices,
	}, nil
}

// ConfigText implements GET /api/config/running: VyOS command output with all
// credential values redacted before it leaves the process.
func (s *LiveService) ConfigText(ctx context.Context) (string, error) {
	data, err := s.client.Show(ctx, []string{"configuration", "commands"})
	if err != nil {
		return "", mapVyosError(err)
	}
	if text, ok := data.(string); ok {
		return redact.RedactConfigText(text), nil
	}
	return "", changes.NewAppError(502, "UNEXPECTED_RESPONSE", "VyOS API 未返回可识别的运行配置文本。")
}

// Search implements GET /api/search.
func (s *LiveService) Search(ctx context.Context, query string) (*SearchResults, error) {
	trimmed := strings.TrimSpace(query)
	needle := strings.ToLower(trimmed)
	results := &SearchResults{Clients: []SearchClient{}, Rules: []SearchRule{}, Routes: []SearchRoute{}, Flows: []SearchFlow{}}
	if needle == "" {
		return results, nil
	}
	config, err := s.readConfig(ctx)
	if err != nil {
		return nil, err
	}
	chains, _ := parseFirewall(config)
	for _, chain := range changes.ChainNames {
		cs := chains[chain]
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
	for _, route := range parseRoutes(config) {
		if len(results.Routes) >= 3 {
			break
		}
		if strings.Contains(strings.ToLower(route.Destination), needle) || strings.Contains(strings.ToLower(route.NextHop), needle) || strings.Contains(strings.ToLower(route.Description), needle) {
			results.Routes = append(results.Routes, SearchRoute{Destination: route.Destination, NextHop: route.NextHop})
		}
	}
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

// PrepareChange implements changes.Router against the running configuration.
func (s *LiveService) PrepareChange(ctx context.Context, input json.RawMessage) (*changes.PreparedChange, error) {
	config, err := s.readConfig(ctx)
	if err != nil {
		return nil, err
	}
	chains, _ := parseFirewall(config)
	natRules, _ := parseNat(config)
	dhcp := parseDhcp(config)
	configuredInterfaces := parseInterfaces(config)
	snapshot, haveFacts, rates := s.obs.observe(ctx)
	leaseObs := observeLeases(snapshot, haveFacts)
	endpoints := mergeEndpoints(leaseObs, snapshot, haveFacts)
	clients := make([]changes.ClientDevice, 0, len(endpoints))
	for i := range endpoints {
		clients = append(clients, endpoints[i].ClientDevice)
	}
	mergedInterfaces := mergeInterfaces(configuredInterfaces, snapshot, haveFacts, rates)
	// Include observed runtime addresses in the write-time address set so a new
	// virtual address cannot collide with a DHCP/SLAAC address that is absent
	// from the running config. Configured admin state and type stay authoritative.
	mergedByName := make(map[string]InterfaceInfo, len(mergedInterfaces))
	for _, iface := range mergedInterfaces {
		mergedByName[iface.Name] = iface
	}
	for i := range configuredInterfaces {
		observed, ok := mergedByName[configuredInterfaces[i].Name]
		if !ok {
			continue
		}
		seen := make(map[string]bool, len(configuredInterfaces[i].Addresses))
		for _, address := range configuredInterfaces[i].Addresses {
			seen[address] = true
		}
		for _, address := range observed.Addresses {
			if address != "" && !seen[address] {
				configuredInterfaces[i].Addresses = append(configuredInterfaces[i].Addresses, address)
				seen[address] = true
			}
		}
	}
	prepareCtx := changes.PrepareContext{
		Mode:            changes.ModeLive,
		Interfaces:      configuredInterfaces,
		InterfaceGuard:  liveInterfaceGuard(config, mergedInterfaces, s.apiURL),
		Firewall:        chains,
		FirewallAliases: parseFirewallAliases(config),
		NatRules:        natRules,
		SourceNatRules:  parseSourceNatRules(config),
		Routes:          parseRoutes(config),
		Clients:         clients,
		DHCP: changes.PrepareDHCP{
			Pools:        dhcp.Pools,
			Leases:       dhcpLeasesFromFacts(leaseObs.active, dhcp.Pools, dhcp.Reservations),
			Reservations: dhcp.Reservations,
			HostMappings: dhcp.HostMappings,
		},
		WireGuard: parseWireGuard(config, changes.ModeLive),
		Reserved:  reservedIDsFromConfig(config),
	}
	for _, session := range parsePppoeSessions(config) {
		prepareCtx.PPPoeSessions = append(prepareCtx.PPPoeSessions, changes.PPPoeSessionSettings{Name: session.Name, Description: session.Description, Enabled: session.Enabled, MTU: session.MTU, MRU: session.MRU})
	}
	if s.secrets != nil {
		prepareCtx.HasSecret = s.secrets.Has
	}
	return changes.PrepareChange(prepareCtx, input, s.nowMs())
}

// ApplyChange implements changes.Router using the configured live backend.
func (s *LiveService) ApplyChange(ctx context.Context, change *changes.StoredChange) (changes.ApplyResult, error) {
	snapshot, err := s.backend.Apply(ctx, change)
	if err != nil {
		return changes.ApplyResult{}, err
	}
	return changes.ApplyResult{Snapshot: snapshot}, nil
}

// ConfirmChange implements changes.Router.
func (s *LiveService) ConfirmChange(ctx context.Context, change *changes.StoredChange) ([]string, error) {
	return s.backend.Confirm(ctx, change, change.SnapshotJSON)
}

// RevertChange implements changes.Router.
func (s *LiveService) RevertChange(ctx context.Context, change *changes.StoredChange, snapshot *string) error {
	return s.backend.Revert(ctx, change, snapshot)
}

// ResolveEvent implements POST /api/security/events/:id/resolve for live
// kernel firewall log events (IDs prefixed with "fwlog-").
func (s *LiveService) ResolveEvent(ctx context.Context, id string, resolved bool) error {
	if !strings.HasPrefix(id, "fwlog-") || s.db == nil {
		return changes.NewAppError(404, "NOT_FOUND", "未找到对应的安全事件。")
	}
	return saveResolvedSecurityEvent(ctx, s.db, id, resolved)
}

var (
	_ Service        = (*LiveService)(nil)
	_ changes.Router = (*LiveService)(nil)
)
