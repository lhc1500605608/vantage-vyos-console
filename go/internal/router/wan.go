package router

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"vantage/internal/changes"
)

// WAN DTOs and read-only posture builder. Sessions come from the VyOS running
// config (interfaces pppoe); runtime facts reuse the same observability
// snapshot, merged InterfaceInfo and kernel routes as the other live views.

const (
	WanKindPppoe = "pppoe"

	WanHealthConnected     = "connected"
	WanHealthDisconnected  = "disconnected"
	WanHealthDialingOrDown = "dialing_or_down"
	WanHealthDisabled      = "disabled"
	WanHealthUnknown       = "unknown"
)

const (
	wanCapabilityReason      = "WAN 态势接口为只读：不支持新增、修改或删除 PPPoE 会话，不支持拨号/断开、默认路由切换或负载均衡配置。"
	wanObservationNotice     = "WAN 态势读取 VyOS running config 的 interfaces pppoe；运行态复用 hostfacts 的接口合并结果与速率，不执行额外命令；认证信息仅返回是否已配置，用户名、密码与密钥值绝不返回。已有会话的说明、MTU 与启停只能另行暂存到变更中心，经差异确认、guardd 提交确认或自动回滚后才生效。"
	wanLiveCapabilityReason  = "支持已有 PPPoE 会话的说明、MTU 与启用状态编辑（经变更中心与 guardd）。当前 Vault 不可用，不支持新建会话；支持删除已禁用会话。仍不支持明文认证凭据、拨号/断开、默认路由、源接口、IPv6配置或负载均衡写入。"
	wanVaultCapabilityReason = "支持已有 PPPoE 会话的说明、MTU 与启用状态编辑，可由管理员引用 Vault 密钥新建禁用会话（凭据仅 apply 时解析），并可删除已禁用会话。不支持删除启用中会话、读取或明文写回凭据、在线修改 MTU、默认路由、IPv6 或负载均衡写入。"
)

// WanCapabilities separates the narrow, controlled write slice from capabilities
// that remain unavailable. Write is true when any guarded write action exists.
type WanCapabilities struct {
	Write           bool   `json:"write"`
	SessionSettings bool   `json:"sessionSettings"`
	SessionCreate   bool   `json:"sessionCreate"`
	SessionDelete   bool   `json:"sessionDelete"`
	Credentials     bool   `json:"credentials"`
	LoadBalancing   bool   `json:"loadBalancing"`
	Reason          string `json:"reason"`
}

func liveWanCapabilities(vaultAvailable bool) WanCapabilities {
	capability := WanCapabilities{Write: true, SessionSettings: true, SessionDelete: true, Reason: wanLiveCapabilityReason}
	if vaultAvailable {
		capability.SessionCreate = true
		capability.Reason = wanVaultCapabilityReason
	}
	return capability
}

// WanSummary is the aggregate view of the PPPoE sessions and kernel defaults.
// Connected counts health=connected; Disconnected counts health=disconnected
// and health=dialing_or_down (known-not-connected). Disabled/unknown sessions
// are never counted as disconnected.
type WanSummary struct {
	Total                   int      `json:"total"`
	Enabled                 int      `json:"enabled"`
	Connected               int      `json:"connected"`
	Disconnected            int      `json:"disconnected"`
	MultiWan                bool     `json:"multiWan"`
	DefaultEgressInterfaces []string `json:"defaultEgressInterfaces"`
	DefaultEgressV6         []string `json:"defaultEgressV6"`
	RuntimeAvailable        bool     `json:"runtimeAvailable"`
}

// WanRuntime is the per-session runtime view taken from the merged
// InterfaceInfo. Nil fields mean "not observed", never a fabricated zero.
// Addresses are canonical, zone-less CIDR strings (or plain addresses).
type WanRuntime struct {
	Available bool     `json:"available"`
	Up        *bool    `json:"up"`
	OperState *string  `json:"operState"`
	Carrier   *bool    `json:"carrier"`
	LowerUp   *bool    `json:"lowerUp"`
	Addresses []string `json:"addresses"`
	RxBytes   *float64 `json:"rxBytes"`
	TxBytes   *float64 `json:"txBytes"`
	RxErrors  *int64   `json:"rxErrors"`
	TxErrors  *int64   `json:"txErrors"`
	RxDrops   *int64   `json:"rxDrops"`
	TxDrops   *int64   `json:"txDrops"`
	RxBps     *float64 `json:"rxBps"`
	TxBps     *float64 `json:"txBps"`
}

// WanSession is one configured PPPoE session plus its observed runtime state.
// Authentication values are never represented; only configured booleans are
// exposed and authRedacted is always true.
type WanSession struct {
	Name                  string     `json:"name"`
	Kind                  string     `json:"kind"`
	Description           string     `json:"description"`
	Enabled               bool       `json:"enabled"`
	SourceInterface       string     `json:"sourceInterface"`
	HasUsername           bool       `json:"hasUsername"`
	HasPasswordConfigured bool       `json:"hasPasswordConfigured"`
	AuthRedacted          bool       `json:"authRedacted"`
	DefaultRoute          *string    `json:"defaultRoute"`
	DefaultRouteDistance  *int       `json:"defaultRouteDistance"`
	MTU                   *int       `json:"mtu"`
	MRU                   *int       `json:"mru"`
	DialOnDemandSeconds   *int       `json:"dialOnDemandSeconds"`
	HoldoffSeconds        *int       `json:"holdoffSeconds"`
	IPv6Enabled           *bool      `json:"ipv6Enabled"`
	ConfiguredIPv4        []string   `json:"configuredIPv4"`
	ConfiguredIPv6        []string   `json:"configuredIPv6"`
	Runtime               WanRuntime `json:"runtime"`
	DefaultEgress         bool       `json:"defaultEgress"`
	Health                string     `json:"health"`
	Reasons               []string   `json:"reasons"`
}

// WanData is the response of GET /api/wan.
type WanData struct {
	Mode           string            `json:"mode"`
	GeneratedAt    int64             `json:"generatedAt"`
	Summary        WanSummary        `json:"summary"`
	Sessions       []WanSession      `json:"sessions"`
	Capabilities   WanCapabilities   `json:"capabilities"`
	LoadBalancing  WanLoadBalancing  `json:"loadBalancing"`
	VersionProfile WanVersionProfile `json:"versionProfile"`
	Notices        []string          `json:"notices"`
}

func wanCapabilities() WanCapabilities {
	return WanCapabilities{Write: false, LoadBalancing: false, Reason: wanCapabilityReason}
}

// ---------------------------------------------------------------------------
// Pure running-config parser
// ---------------------------------------------------------------------------

func pppoeIndex(name string) (int, bool) {
	if !strings.HasPrefix(name, "pppoe") {
		return 0, false
	}
	suffix := strings.TrimPrefix(name, "pppoe")
	if suffix == "" {
		return 0, false
	}
	value, err := strconv.Atoi(suffix)
	if err != nil || value < 0 {
		return 0, false
	}
	return value, true
}

func sortedPppoeNames(nodes configMap) []string {
	names := sortedKeys(nodes)
	sort.SliceStable(names, func(i, j int) bool {
		a, aok := pppoeIndex(names[i])
		b, bok := pppoeIndex(names[j])
		if aok && bok && a != b {
			return a < b
		}
		if aok != bok {
			return aok
		}
		return names[i] < names[j]
	})
	return names
}

// parsePppoeSessions extracts only the fields in the WAN model from
// interfaces pppoe. Unknown config nodes and credential values are never
// copied into the result.
func parsePppoeSessions(config configMap) []WanSession {
	nodes := asObj(asObj(config["interfaces"])["pppoe"])
	names := sortedPppoeNames(nodes)
	sessions := make([]WanSession, 0, len(names))
	for _, name := range names {
		node := asObj(nodes[name])
		auth := asObj(node["authentication"])
		description := ""
		if text := asString(node["description"]); text != nil {
			description = *text
		}
		sourceInterface := ""
		if text := asString(node["source-interface"]); text != nil {
			sourceInterface = strings.TrimSpace(*text)
		}
		ipv4, ipv6 := pppoeConfiguredAddresses(node)
		sessions = append(sessions, WanSession{
			Name:                  name,
			Kind:                  WanKindPppoe,
			Description:           description,
			Enabled:               !has(node, "disable"),
			SourceInterface:       sourceInterface,
			HasUsername:           pppoeCredentialConfigured(auth, "user", "username"),
			HasPasswordConfigured: pppoeCredentialConfigured(auth, "password", "encrypted-password"),
			AuthRedacted:          true,
			DefaultRoute:          pppoeDefaultRoute(node),
			DefaultRouteDistance:  pppoeNonNegativeInt(node["default-route-distance"]),
			MTU:                   pppoePositiveInt(node["mtu"]),
			MRU:                   pppoePositiveInt(node["mru"]),
			DialOnDemandSeconds:   pppoeDialOnDemandSeconds(node),
			HoldoffSeconds:        pppoePositiveInt(node["holdoff"]),
			IPv6Enabled:           pppoeIPv6Enabled(node),
			ConfiguredIPv4:        ipv4,
			ConfiguredIPv6:        ipv6,
			Runtime:               WanRuntime{Available: false, Addresses: []string{}},
			DefaultEgress:         false,
			Health:                WanHealthUnknown,
			Reasons:               []string{},
		})
	}
	return sessions
}

func pppoeCredentialConfigured(auth configMap, keys ...string) bool {
	for _, key := range keys {
		raw, ok := auth[key]
		if !ok || raw == nil {
			continue
		}
		switch value := raw.(type) {
		case string:
			if strings.TrimSpace(value) != "" {
				return true
			}
		case map[string]any:
			if len(value) > 0 {
				return true
			}
		default:
			if text, ok := numberText(raw); ok && strings.TrimSpace(text) != "" {
				return true
			}
		}
	}
	return false
}

func pppoeDefaultRoute(node configMap) *string {
	// Current VyOS (1.4+/rolling) installs the peer default route by default and
	// expresses suppression as a valueless no-default-route flag. Older configs
	// used default-route auto|force|none; support both without rewriting either.
	if has(node, "no-default-route") {
		return changes.Ptr("none")
	}
	raw, ok := node["default-route"]
	if !ok || raw == nil {
		return changes.Ptr("auto")
	}
	switch value := raw.(type) {
	case map[string]any:
		if len(value) == 0 {
			return changes.Ptr("auto")
		}
		return nil
	case bool:
		if value {
			return changes.Ptr("auto")
		}
		return changes.Ptr("none")
	}
	if text := asString(raw); text != nil {
		trimmed := strings.TrimSpace(*text)
		if trimmed != "" {
			return &trimmed
		}
	}
	return nil
}

func pppoePositiveInt(raw any) *int {
	text := asString(raw)
	if text == nil {
		return nil
	}
	value, err := strconv.Atoi(strings.TrimSpace(*text))
	if err != nil || value <= 0 {
		return nil
	}
	return &value
}

func pppoeNonNegativeInt(raw any) *int {
	text := asString(raw)
	if text == nil {
		return nil
	}
	value, err := strconv.Atoi(strings.TrimSpace(*text))
	if err != nil || value < 0 {
		return nil
	}
	return &value
}

func pppoeDialOnDemandSeconds(node configMap) *int {
	// Rolling syntax: connect-on-demand flag with optional idle-timeout value.
	// Legacy syntax carried the interval on dial-on-demand itself.
	if _, ok := node["connect-on-demand"]; ok {
		if idle := pppoeNonNegativeInt(node["idle-timeout"]); idle != nil {
			return idle
		}
		return changes.Ptr(0)
	}
	raw, ok := node["dial-on-demand"]
	if !ok || raw == nil {
		return nil
	}
	if value, ok := raw.(map[string]any); ok {
		if len(value) == 0 {
			return changes.Ptr(0)
		}
		return nil
	}
	if text, ok := raw.(string); ok && strings.TrimSpace(text) == "" {
		return changes.Ptr(0)
	}
	text := asString(raw)
	if text == nil {
		return nil
	}
	seconds, err := strconv.Atoi(strings.TrimSpace(*text))
	if err != nil || seconds < 0 {
		return nil
	}
	return &seconds
}

func wanBoolValue(raw any) (bool, bool) {
	switch value := raw.(type) {
	case bool:
		return value, true
	case string:
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "true", "yes", "on", "enable", "enabled", "1":
			return true, true
		case "false", "no", "off", "disable", "disabled", "0":
			return false, true
		}
	}
	return false, false
}

func pppoeIPv6Enabled(node configMap) *bool {
	raw, ok := node["ipv6"]
	if !ok || raw == nil {
		return nil
	}
	switch value := raw.(type) {
	case map[string]any:
		if has(value, "disable") {
			return changes.Ptr(false)
		}
		if enable, ok := value["enable"]; ok {
			if inner, isMap := enable.(map[string]any); isMap {
				return changes.Ptr(!has(inner, "disable"))
			}
			if parsed, ok := wanBoolValue(enable); ok {
				return changes.Ptr(parsed)
			}
			return changes.Ptr(true)
		}
		// Rolling syntax enables IPv6 with ipv6 address autoconf and/or
		// dhcpv6-options rather than the legacy ipv6 enable flag.
		if address, ok := value["address"]; ok && address != nil {
			if inner, isMap := address.(map[string]any); !isMap || len(inner) > 0 {
				return changes.Ptr(true)
			}
		}
		if options, ok := value["dhcpv6-options"]; ok && options != nil {
			if inner, isMap := options.(map[string]any); !isMap || len(inner) > 0 {
				return changes.Ptr(true)
			}
		}
		return nil
	case bool:
		return changes.Ptr(value)
	case string:
		if parsed, ok := wanBoolValue(value); ok {
			return changes.Ptr(parsed)
		}
	}
	return nil
}

func pppoeConfiguredAddresses(node configMap) ([]string, []string) {
	ipv4 := []string{}
	ipv6 := []string{}
	seen4 := map[string]bool{}
	seen6 := map[string]bool{}
	for _, raw := range asList(node["address"]) {
		text := asString(raw)
		if text == nil {
			continue
		}
		value := strings.TrimSpace(*text)
		if value == "" {
			continue
		}
		address, ok := parseWanAddress(value)
		if !ok {
			continue
		}
		if address.Is4() {
			if !seen4[value] {
				seen4[value] = true
				ipv4 = append(ipv4, value)
			}
			continue
		}
		if !seen6[value] {
			seen6[value] = true
			ipv6 = append(ipv6, value)
		}
	}
	return ipv4, ipv6
}

func parseWanAddress(raw string) (netip.Addr, bool) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return netip.Addr{}, false
	}
	if prefix, err := netip.ParsePrefix(text); err == nil {
		return prefix.Addr().Unmap().WithZone(""), true
	}
	if address, err := netip.ParseAddr(text); err == nil {
		return address.Unmap().WithZone(""), true
	}
	return netip.Addr{}, false
}

// ---------------------------------------------------------------------------
// Runtime merge / health / summary
// ---------------------------------------------------------------------------

func wanRuntimeFromInterface(info *InterfaceInfo) WanRuntime {
	runtime := WanRuntime{
		Available: true,
		OperState: copyStringPtr(info.OperState),
		Carrier:   copyBoolPtr(info.Carrier),
		LowerUp:   copyBoolPtr(info.LowerUp),
		Addresses: normalizedWanAddresses(info.RuntimeAddresses),
		RxBytes:   copyFloatPtr(info.RxBytes),
		TxBytes:   copyFloatPtr(info.TxBytes),
		RxErrors:  copyInt64Ptr(info.RxErrors),
		TxErrors:  copyInt64Ptr(info.TxErrors),
		RxDrops:   copyInt64Ptr(info.RxDrops),
		TxDrops:   copyInt64Ptr(info.TxDrops),
		RxBps:     copyFloatPtr(info.RxBps),
		TxBps:     copyFloatPtr(info.TxBps),
	}
	switch info.OperStatus {
	case "up":
		runtime.Up = changes.Ptr(true)
	case "down":
		runtime.Up = changes.Ptr(false)
	}
	return runtime
}

func normalizedWanAddresses(raw []InterfaceAddress) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, item := range raw {
		text := normalizeWanAddress(item)
		if text == "" || seen[text] {
			continue
		}
		seen[text] = true
		out = append(out, text)
	}
	return out
}

func normalizeWanAddress(item InterfaceAddress) string {
	address, ok := parseWanInterfaceAddress(item)
	if !ok {
		return ""
	}
	bits := -1
	if item.PrefixLen != nil {
		bits = *item.PrefixLen
	}
	if bits < 0 {
		if prefix, err := netip.ParsePrefix(strings.TrimSpace(item.CIDR)); err == nil && prefix.Addr().Is4() == address.Is4() {
			bits = prefix.Bits()
		}
	}
	maxBits := 128
	if address.Is4() {
		maxBits = 32
	}
	if bits >= 0 && bits <= maxBits {
		return netip.PrefixFrom(address, bits).String()
	}
	return address.String()
}

func parseWanInterfaceAddress(item InterfaceAddress) (netip.Addr, bool) {
	if address, ok := parseWanAddress(item.Local); ok {
		return address, true
	}
	if prefix, err := netip.ParsePrefix(strings.TrimSpace(item.CIDR)); err == nil {
		return prefix.Addr().Unmap().WithZone(""), true
	}
	return netip.Addr{}, false
}

func isGlobalWanAddress(address netip.Addr, scope string) bool {
	if !address.IsValid() || address.IsUnspecified() || address.IsLoopback() ||
		address.IsMulticast() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() ||
		address.IsInterfaceLocalMulticast() {
		return false
	}
	if !address.IsGlobalUnicast() {
		return false
	}
	if scope != "" {
		switch strings.ToLower(strings.TrimSpace(scope)) {
		case "global", "universe":
		default:
			return false
		}
	}
	return true
}

func hasGlobalWanAddress(raw []InterfaceAddress) bool {
	for _, item := range raw {
		if item.Tentative || item.DadFailed {
			continue
		}
		address, ok := parseWanInterfaceAddress(item)
		if !ok {
			continue
		}
		if isGlobalWanAddress(address, item.Scope) {
			return true
		}
	}
	return false
}

func classifyWanHealth(session WanSession, runtime WanRuntime, info *InterfaceInfo, runtimeAvailable bool) (string, []string) {
	if !session.Enabled {
		return WanHealthDisabled, []string{"配置中已禁用该 PPPoE 会话（disable）"}
	}
	if !runtime.Available || info == nil {
		if !runtimeAvailable {
			return WanHealthUnknown, []string{"未采集到本机接口运行态（hostfacts 不可用或 interfaces 段不可读），无法判断链路与拨号状态"}
		}
		return WanHealthUnknown, []string{"运行态未观测到该接口（内核中未发现对应设备，可能尚未发起拨号）"}
	}
	if runtime.Up != nil && *runtime.Up {
		if hasGlobalWanAddress(info.RuntimeAddresses) {
			return WanHealthConnected, []string{}
		}
		return WanHealthDialingOrDown, []string{"接口已 UP，但未获得非链路本地的全局 IPv4/IPv6 地址（可能正在拨号或地址尚未就绪）"}
	}
	if runtime.Up != nil && !*runtime.Up {
		if runtime.OperState != nil && *runtime.OperState != "" {
			return WanHealthDisconnected, []string{fmt.Sprintf("接口运行态为 DOWN（operState=%s），未连接", *runtime.OperState)}
		}
		return WanHealthDisconnected, []string{"接口运行态为 DOWN，未连接"}
	}
	return WanHealthDialingOrDown, []string{"接口存在但无法确认 UP/DOWN 状态，且未确认可用的全局地址"}
}

func defaultEgressDevices(routes []KernelRoute, family string) []string {
	seen := map[string]bool{}
	out := []string{}
	add := func(dev string) {
		dev = strings.TrimSpace(dev)
		if dev == "" || seen[dev] {
			return
		}
		seen[dev] = true
		out = append(out, dev)
	}
	for _, route := range routes {
		if normalizeAddressFamily(route.Family) != family || !route.Default {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(route.Type)) {
		case "", "unicast":
		default:
			continue
		}
		add(route.Dev)
		for _, hop := range route.Nexthops {
			add(hop.Dev)
		}
	}
	sort.Strings(out)
	return out
}

func formatWanDeviceList(devices []string) string {
	if len(devices) == 0 {
		return "[]"
	}
	return "[" + strings.Join(devices, ", ") + "]"
}

func wanMultiWanNotice(summary WanSummary, routesAvailable bool) string {
	verdict := "false"
	if summary.MultiWan {
		verdict = "true"
	}
	parts := []string{}
	if summary.Enabled >= 2 {
		parts = append(parts, fmt.Sprintf("启用 PPPoE 会话 %d 个（≥2）", summary.Enabled))
	} else {
		parts = append(parts, fmt.Sprintf("启用 PPPoE 会话 %d 个（<2）", summary.Enabled))
	}
	if !routesAvailable {
		parts = append(parts, "内核路由表不可用，无法按内核默认出口判断多出口")
	} else {
		kernelMulti := len(summary.DefaultEgressInterfaces) > 1 || len(summary.DefaultEgressV6) > 1
		detail := fmt.Sprintf("内核默认出口 IPv4 %s、IPv6 %s", formatWanDeviceList(summary.DefaultEgressInterfaces), formatWanDeviceList(summary.DefaultEgressV6))
		if kernelMulti {
			detail += "（存在多个内核默认出口）"
		} else {
			detail += "（内核默认出口不超过 1 个）"
		}
		parts = append(parts, detail)
	}
	return "多 WAN 判定：" + verdict + " — " + strings.Join(parts, "；") + "。启用 PPPoE 会话 ≥2 或内核默认出口多于 1 个即判定为多 WAN。"
}

// buildWanData combines parser output with the merged runtime interfaces and
// kernel routes. routesAvailable/runtimeAvailable are the section-level
// availability flags; missing observations stay nil/unknown instead of zero.
func buildWanData(mode string, generatedAt int64, sessions []WanSession, interfaces []InterfaceInfo, kernelRoutes []KernelRoute, routesAvailable bool, runtimeAvailable bool, routeErrors []string) *WanData {
	interfacesByName := map[string]*InterfaceInfo{}
	for i := range interfaces {
		if interfaces[i].Name != "" {
			interfacesByName[interfaces[i].Name] = &interfaces[i]
		}
	}
	defaultV4 := []string{}
	defaultV6 := []string{}
	if routesAvailable {
		defaultV4 = defaultEgressDevices(kernelRoutes, "ipv4")
		defaultV6 = defaultEgressDevices(kernelRoutes, "ipv6")
	}
	egressV4 := make(map[string]bool, len(defaultV4))
	for _, dev := range defaultV4 {
		egressV4[dev] = true
	}
	egressV6 := make(map[string]bool, len(defaultV6))
	for _, dev := range defaultV6 {
		egressV6[dev] = true
	}

	out := make([]WanSession, 0, len(sessions))
	for _, session := range sessions {
		if session.Kind == "" {
			session.Kind = WanKindPppoe
		}
		session.AuthRedacted = true
		if session.ConfiguredIPv4 == nil {
			session.ConfiguredIPv4 = []string{}
		}
		if session.ConfiguredIPv6 == nil {
			session.ConfiguredIPv6 = []string{}
		}
		var info *InterfaceInfo
		if runtimeAvailable {
			if found := interfacesByName[session.Name]; found != nil && found.RuntimePresent {
				info = found
			}
		}
		runtime := WanRuntime{Available: false, Addresses: []string{}}
		if info != nil {
			runtime = wanRuntimeFromInterface(info)
		}
		session.Runtime = runtime
		session.DefaultEgress = egressV4[session.Name] || egressV6[session.Name]
		session.Health, session.Reasons = classifyWanHealth(session, runtime, info, runtimeAvailable)
		if session.Reasons == nil {
			session.Reasons = []string{}
		}
		out = append(out, session)
	}

	summary := WanSummary{
		Total:                   len(out),
		MultiWan:                false,
		DefaultEgressInterfaces: defaultV4,
		DefaultEgressV6:         defaultV6,
		RuntimeAvailable:        runtimeAvailable,
	}
	for _, session := range out {
		if session.Enabled {
			summary.Enabled++
		}
		switch session.Health {
		case WanHealthConnected:
			summary.Connected++
		case WanHealthDisconnected, WanHealthDialingOrDown:
			summary.Disconnected++
		}
	}
	kernelMulti := len(defaultV4) > 1 || len(defaultV6) > 1
	summary.MultiWan = summary.Enabled >= 2 || kernelMulti

	notices := []string{wanObservationNotice}
	if !runtimeAvailable {
		notices = append(notices, "未采集到本机接口运行态（hostfacts 不可用或 interfaces 段不可读）：runtime.available=false，运行态字段为空，启用会话健康状态为 unknown（禁用会话为 disabled）。")
	}
	if !routesAvailable {
		notices = append(notices, "未采集到内核路由表：defaultEgressInterfaces/defaultEgressV6 为空，defaultEgress 均为 false，无法依据内核默认路由判断多出口。")
	} else if len(routeErrors) > 0 {
		notices = append(notices, "部分内核路由表读取失败："+strings.Join(routeErrors, "；"))
	}
	if len(out) == 0 {
		notices = append(notices, "运行配置中未发现 interfaces pppoe 会话。")
	}
	notices = append(notices, wanMultiWanNotice(summary, routesAvailable))
	return &WanData{
		Mode: mode, GeneratedAt: generatedAt, Summary: summary, Sessions: out,
		Capabilities: wanCapabilities(), Notices: notices,
	}
}

// ---------------------------------------------------------------------------
// Service implementations
// ---------------------------------------------------------------------------

// Wan implements GET /api/wan for the live VyOS-backed router.
func (s *LiveService) Wan(ctx context.Context) (*WanData, error) {
	config, err := s.readConfig(ctx)
	if err != nil {
		return nil, err
	}
	snapshot, haveFacts, rates := s.obs.observe(ctx)
	runtimeAvailable := haveFacts && snapshot.Interfaces.Available
	interfaces := mergeInterfaces(parseInterfaces(config), snapshot, haveFacts, rates)
	kernelRoutes, routesAvailable, routeErrors := kernelRoutesFromFacts(snapshot, haveFacts)
	sessions := parsePppoeSessions(config)
	data := buildWanData(changes.ModeLive, s.nowMs(), sessions, interfaces, kernelRoutes, routesAvailable, runtimeAvailable, routeErrors)
	data.LoadBalancing = parseWanLoadBalancing(config)
	data.VersionProfile = detectWanVersionProfile(s.client.Info(ctx).Version, config)
	data.Capabilities = liveWanCapabilities(s.secrets != nil)
	return data, nil
}

// Wan implements GET /api/wan for the demo router. Demo mode does not model
// PPPoE/multi-WAN state: sessions stay empty and every counter is zero.
func (s *DemoService) Wan(ctx context.Context) (*WanData, error) {
	return &WanData{
		Mode:        changes.ModeDemo,
		GeneratedAt: s.nowMs(),
		Summary: WanSummary{
			DefaultEgressInterfaces: []string{},
			DefaultEgressV6:         []string{},
		},
		Sessions:       []WanSession{},
		Capabilities:   wanCapabilities(),
		LoadBalancing:  WanLoadBalancing{ReadOnly: true, Configured: false, InterfaceHealth: []WanInterfaceHealth{}, Rules: []WanBalanceRule{}, Unsupported: []string{}, Notice: "演示模式未建模负载均衡策略。"},
		VersionProfile: WanVersionProfile{ObservedVersion: "", VersionSource: "unavailable", Era: "unknown", ExpectedDialect: "unknown", ConfigDialect: "not_configured", Warnings: []string{}, Notice: "演示模式未探测 VyOS 版本或运行配置语法。"},
		Notices: []string{
			"演示模式未对多 WAN / PPPoE 会话建模：sessions 为空，summary 为零值，runtimeAvailable=false。",
			"WAN 态势为只读：不提供 PPPoE 拨号/断开、配置写入或负载均衡。",
		},
	}, nil
}
