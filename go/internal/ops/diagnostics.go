package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
)

const (
	defaultPingCount    = 3
	defaultMaxHops      = 8
	defaultPingTimeout  = 12 * time.Second
	defaultTraceTimeout = 18 * time.Second
	defaultDNSTimeout   = 5 * time.Second
	defaultTCPTimeout   = 5 * time.Second
)

// DNSResolver is the subset of *net.Resolver used by live DNS diagnostics.
type DNSResolver interface {
	LookupIP(ctx context.Context, network, host string) ([]net.IP, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
}

type DialContextFunc func(ctx context.Context, network, address string) (net.Conn, error)

// DiagnosticsConfig configures live probe seams; zero values select host defaults.
type DiagnosticsConfig struct {
	Mode              Mode
	Clock             func() time.Time
	Runner            CommandRunner
	Platform          string
	Env               map[string]string
	FileExists        func(string) bool
	Resolver          DNSResolver
	DialContext       DialContextFunc
	PingTimeout       time.Duration
	TracerouteTimeout time.Duration
	DNSTimeout        time.Duration
	TCPTimeout        time.Duration
}

type DiagnosticsService struct {
	mode              Mode
	clock             func() time.Time
	runner            CommandRunner
	platform          string
	env               map[string]string
	fileExists        func(string) bool
	resolver          DNSResolver
	dialContext       DialContextFunc
	pingTimeout       time.Duration
	tracerouteTimeout time.Duration
	dnsTimeout        time.Duration
	tcpTimeout        time.Duration
}

func NewDiagnosticsService(cfg DiagnosticsConfig) *DiagnosticsService {
	mode := cfg.Mode
	if mode != ModeDemo {
		mode = ModeLive
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	runner := cfg.Runner
	if runner == nil {
		runner = ExecRunner{}
	}
	platform := cfg.Platform
	if platform == "" {
		platform = runtime.GOOS
	}
	env := cfg.Env
	if env == nil {
		env = currentEnvironment()
	}
	resolver := cfg.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	dialContext := cfg.DialContext
	if dialContext == nil {
		dialer := &net.Dialer{}
		dialContext = dialer.DialContext
	}
	pingTimeout := cfg.PingTimeout
	if pingTimeout <= 0 {
		pingTimeout = defaultPingTimeout
	}
	traceTimeout := cfg.TracerouteTimeout
	if traceTimeout <= 0 {
		traceTimeout = defaultTraceTimeout
	}
	dnsTimeout := cfg.DNSTimeout
	if dnsTimeout <= 0 {
		dnsTimeout = defaultDNSTimeout
	}
	tcpTimeout := cfg.TCPTimeout
	if tcpTimeout <= 0 {
		tcpTimeout = defaultTCPTimeout
	}
	return &DiagnosticsService{
		mode:              mode,
		clock:             clock,
		runner:            runner,
		platform:          platformName(platform),
		env:               env,
		fileExists:        cfg.FileExists,
		resolver:          resolver,
		dialContext:       dialContext,
		pingTimeout:       pingTimeout,
		tracerouteTimeout: traceTimeout,
		dnsTimeout:        dnsTimeout,
		tcpTimeout:        tcpTimeout,
	}
}

func currentEnvironment() map[string]string {
	entries := os.Environ()
	env := make(map[string]string, len(entries))
	for _, entry := range entries {
		key, value, ok := strings.Cut(entry, "=")
		if ok {
			env[key] = value
		}
	}
	return env
}

type PingRequest struct {
	Host  string
	Count *int
}

type TracerouteRequest struct {
	Host    string
	MaxHops *int
}

type DNSRequest struct {
	Hostname string
	Type     DnsRecordType
}

type TCPRequest struct {
	Host string
	Port int
}

func (s *DiagnosticsService) now() time.Time { return s.clock() }

func (s *DiagnosticsService) nowMillis() int64 { return s.clock().UnixMilli() }

// Dispatch strictly decodes a JSON body for kind and executes that diagnostic.
func (s *DiagnosticsService) Dispatch(ctx context.Context, kind string, body []byte) (DiagnosticResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	switch DiagnosticKind(kind) {
	case DiagnosticPing:
		req, err := decodePingRequest(body)
		if err != nil {
			return DiagnosticResult{}, err
		}
		return s.Ping(ctx, req)
	case DiagnosticTraceroute:
		req, err := decodeTracerouteRequest(body)
		if err != nil {
			return DiagnosticResult{}, err
		}
		return s.Traceroute(ctx, req)
	case DiagnosticDNS:
		req, err := decodeDNSRequest(body)
		if err != nil {
			return DiagnosticResult{}, err
		}
		return s.DNS(ctx, req)
	case DiagnosticTCP:
		req, err := decodeTCPRequest(body)
		if err != nil {
			return DiagnosticResult{}, err
		}
		return s.TCP(ctx, req)
	default:
		return DiagnosticResult{}, validationError("不支持的诊断类型。")
	}
}

func decodeObject(data []byte) (map[string]json.RawMessage, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed[0] != '{' {
		return nil, validationError("请求体必须是 JSON 对象。")
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &object); err != nil || object == nil {
		return nil, validationError("请求体不是有效的 JSON 对象。")
	}
	return object, nil
}

func rejectUnknown(object map[string]json.RawMessage, allowed ...string) error {
	for key := range object {
		known := false
		for _, candidate := range allowed {
			if key == candidate {
				known = true
				break
			}
		}
		if !known {
			return validationError("诊断参数包含不支持的字段：%s。", key)
		}
	}
	return nil
}

func decodeStringField(raw json.RawMessage, missingMessage string) (string, error) {
	if len(raw) == 0 || strings.TrimSpace(string(raw)) == "null" {
		return "", validationError("%s", missingMessage)
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", validationError("%s", missingMessage)
	}
	return value, nil
}

func decodeOptionalInt(object map[string]json.RawMessage, key string) (*int, error) {
	raw, ok := object[key]
	if !ok {
		return nil, nil
	}
	if strings.TrimSpace(string(raw)) == "null" {
		return nil, validationError("%s 必须是整数。", key)
	}
	var value float64
	if err := json.Unmarshal(raw, &value); err != nil || math.IsNaN(value) || math.IsInf(value, 0) || math.Trunc(value) != value || value < -1e9 || value > 1e9 {
		return nil, validationError("%s 必须是整数。", key)
	}
	integer := int(value)
	return &integer, nil
}

func decodePingRequest(data []byte) (PingRequest, error) {
	object, err := decodeObject(data)
	if err != nil {
		return PingRequest{}, err
	}
	if err := rejectUnknown(object, "host", "count"); err != nil {
		return PingRequest{}, err
	}
	host, err := decodeStringField(object["host"], "请输入目标主机名或 IP 地址")
	if err != nil {
		return PingRequest{}, err
	}
	count, err := decodeOptionalInt(object, "count")
	if err != nil {
		return PingRequest{}, err
	}
	return PingRequest{Host: host, Count: count}, nil
}

func decodeTracerouteRequest(data []byte) (TracerouteRequest, error) {
	object, err := decodeObject(data)
	if err != nil {
		return TracerouteRequest{}, err
	}
	if err := rejectUnknown(object, "host", "maxHops"); err != nil {
		return TracerouteRequest{}, err
	}
	host, err := decodeStringField(object["host"], "请输入目标主机名或 IP 地址")
	if err != nil {
		return TracerouteRequest{}, err
	}
	maxHops, err := decodeOptionalInt(object, "maxHops")
	if err != nil {
		return TracerouteRequest{}, err
	}
	return TracerouteRequest{Host: host, MaxHops: maxHops}, nil
}

func decodeDNSRequest(data []byte) (DNSRequest, error) {
	object, err := decodeObject(data)
	if err != nil {
		return DNSRequest{}, err
	}
	if err := rejectUnknown(object, "hostname", "type"); err != nil {
		return DNSRequest{}, err
	}
	hostname, err := decodeStringField(object["hostname"], "请输入目标主机名或 IP 地址")
	if err != nil {
		return DNSRequest{}, err
	}
	recordType, err := decodeStringField(object["type"], "请选择 DNS 记录类型。")
	if err != nil {
		return DNSRequest{}, err
	}
	return DNSRequest{Hostname: hostname, Type: DnsRecordType(recordType)}, nil
}

func decodeTCPRequest(data []byte) (TCPRequest, error) {
	object, err := decodeObject(data)
	if err != nil {
		return TCPRequest{}, err
	}
	if err := rejectUnknown(object, "host", "port"); err != nil {
		return TCPRequest{}, err
	}
	host, err := decodeStringField(object["host"], "请输入目标主机名或 IP 地址")
	if err != nil {
		return TCPRequest{}, err
	}
	rawPort, ok := object["port"]
	if !ok || strings.TrimSpace(string(rawPort)) == "null" {
		return TCPRequest{}, validationError("TCP 端口必须是 1–65535 的整数。")
	}
	var port float64
	if err := json.Unmarshal(rawPort, &port); err != nil || math.IsNaN(port) || math.IsInf(port, 0) || math.Trunc(port) != port || port < -1e9 || port > 1e9 {
		return TCPRequest{}, validationError("TCP 端口必须是 1–65535 的整数。")
	}
	return TCPRequest{Host: host, Port: int(port)}, nil
}

func (s *DiagnosticsService) Ping(ctx context.Context, req PingRequest) (DiagnosticResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	host, err := NormalizeDiagnosticHost(req.Host)
	if err != nil {
		return DiagnosticResult{}, err
	}
	count := defaultPingCount
	if req.Count != nil {
		count = *req.Count
	}
	if count < 1 || count > 4 {
		return DiagnosticResult{}, validationError("探测次数必须在 1–4 之间。")
	}
	startedAt := s.nowMillis()
	if s.mode == ModeDemo {
		return simulatedPing(host, count, startedAt), nil
	}
	return s.livePing(ctx, host, count, startedAt), nil
}

func (s *DiagnosticsService) Traceroute(ctx context.Context, req TracerouteRequest) (DiagnosticResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	host, err := NormalizeDiagnosticHost(req.Host)
	if err != nil {
		return DiagnosticResult{}, err
	}
	maxHops := defaultMaxHops
	if req.MaxHops != nil {
		maxHops = *req.MaxHops
	}
	if maxHops < 1 || maxHops > 16 {
		return DiagnosticResult{}, validationError("最大跳数必须在 1–16 之间。")
	}
	startedAt := s.nowMillis()
	if s.mode == ModeDemo {
		return simulatedTraceroute(host, maxHops, startedAt), nil
	}
	return s.liveTraceroute(ctx, host, maxHops, startedAt), nil
}

func validRecordType(value DnsRecordType) bool {
	switch value {
	case DNSA, DNSAAAA, DNSCNAME, DNSMX, DNSTXT, DNSNS:
		return true
	default:
		return false
	}
}

func (s *DiagnosticsService) DNS(ctx context.Context, req DNSRequest) (DiagnosticResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	hostname, err := normalizeDNSHostname(req.Hostname)
	if err != nil {
		return DiagnosticResult{}, err
	}
	if !validRecordType(req.Type) {
		return DiagnosticResult{}, validationError("DNS 记录类型必须是 A、AAAA、CNAME、MX、TXT 或 NS。")
	}
	startedAt := s.nowMillis()
	if s.mode == ModeDemo {
		return simulatedDNS(hostname, req.Type, startedAt), nil
	}
	return s.liveDNS(ctx, hostname, req.Type, startedAt), nil
}

func (s *DiagnosticsService) TCP(ctx context.Context, req TCPRequest) (DiagnosticResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	host, err := NormalizeDiagnosticHost(req.Host)
	if err != nil {
		return DiagnosticResult{}, err
	}
	if req.Port < 1 || req.Port > 65535 {
		return DiagnosticResult{}, validationError("TCP 端口必须在 1–65535 之间。")
	}
	startedAt := s.nowMillis()
	if s.mode == ModeDemo {
		return simulatedTCP(host, req.Port, startedAt), nil
	}
	return s.liveTCP(ctx, host, req.Port), nil
}

// ── Deterministic demo simulator (ports server/diagnostics.ts) ─────────────────────────────

func stableHash(text string) uint32 {
	hash := uint32(0x811c9dc5)
	for _, codeUnit := range utf16.Encode([]rune(text)) {
		hash ^= uint32(codeUnit)
		hash *= 0x01000193
	}
	return hash
}

func isSimulatedOffline(host string) bool {
	value := strings.ToLower(host)
	return strings.Contains(value, "offline") || strings.Contains(value, "unreachable") ||
		strings.HasSuffix(value, ".invalid") || strings.HasSuffix(value, ".down")
}

func simulatedIP(host string, seed int) string {
	family := ipFamily(host)
	if family == 4 || family == 6 {
		return host
	}
	if host == "localhost" {
		return "127.0.0.1"
	}
	hash := stableHash(host + ":" + strconv.Itoa(seed))
	return fmt.Sprintf("203.0.113.%d", 10+hash%230)
}

func baseResult(mode Mode, kind DiagnosticKind, target string, startedAt int64) DiagnosticResult {
	source := "console-host"
	if mode == ModeDemo {
		source = "demo-simulator"
	}
	return DiagnosticResult{
		Kind:       kind,
		Target:     target,
		Mode:       mode,
		Source:     source,
		Simulated:  mode == ModeDemo,
		OK:         false,
		StartedAt:  startedAt,
		DurationMs: 0,
		Summary:    "",
		Fields:     []DiagnosticField{},
		Lines:      []string{},
		Error:      nil,
	}
}

func toFixed(value float64, digits int) string {
	return strconv.FormatFloat(value, 'f', digits, 64)
}

func numberFromFixed(value float64, digits int) float64 {
	parsed, err := strconv.ParseFloat(toFixed(value, digits), 64)
	if err != nil {
		return value
	}
	return parsed
}

func formatNumber(value float64) string {
	return strconv.FormatFloat(value, 'f', -1, 64)
}

func jsRound(value float64) float64 {
	return math.Floor(value + 0.5)
}

func simulatedPing(host string, count int, startedAt int64) DiagnosticResult {
	result := baseResult(ModeDemo, DiagnosticPing, host, startedAt)
	hash := stableHash("ping:" + host)
	offline := isSimulatedOffline(host)
	avg := numberFromFixed(2+float64(hash%2300)/100, 2)
	jitter := numberFromFixed(avg*0.18, 2)
	result.DurationMs = numberFromFixed(avg*float64(count)+4+float64(hash%9), 2)
	result.OK = !offline
	if offline {
		result.Summary = "模拟结果：目标不可达，100% 丢包。"
		result.Fields = []DiagnosticField{
			{Label: "发送", Value: strconv.Itoa(count)},
			{Label: "收到", Value: "0"},
			{Label: "丢包率", Value: "100%"},
		}
		result.Lines = make([]string, 0, count)
		for index := 0; index < count; index++ {
			result.Lines = append(result.Lines, fmt.Sprintf("模拟请求 %d：请求超时。", index+1))
		}
		return result
	}
	result.Summary = fmt.Sprintf("模拟结果：%d 个探测全部收到回复，平均 %s ms。", count, formatNumber(avg))
	result.Fields = []DiagnosticField{
		{Label: "发送", Value: strconv.Itoa(count)},
		{Label: "收到", Value: strconv.Itoa(count)},
		{Label: "丢包率", Value: "0%"},
		{Label: "最短 RTT", Value: toFixed(math.Max(0.1, avg-jitter), 2) + " ms"},
		{Label: "平均 RTT", Value: formatNumber(avg) + " ms"},
		{Label: "最长 RTT", Value: toFixed(avg+jitter, 2) + " ms"},
	}
	result.Lines = make([]string, 0, count)
	for index := 0; index < count; index++ {
		rtt := numberFromFixed(avg+(float64(stableHash(fmt.Sprintf("%s:%d", host, index))%100)/100-0.5)*jitter*2, 2)
		elapsed := math.Max(0.12, rtt)
		result.Lines = append(result.Lines, fmt.Sprintf(
			"64 bytes from %s: icmp_seq=%d ttl=57 time=%s ms（演示模拟）",
			simulatedIP(host, 0), index+1, toFixed(elapsed, 2),
		))
	}
	return result
}

func simulatedTraceroute(host string, maxHops int, startedAt int64) DiagnosticResult {
	result := baseResult(ModeDemo, DiagnosticTraceroute, host, startedAt)
	hash := stableHash("trace:" + host)
	offline := isSimulatedOffline(host)
	destination := simulatedIP(host, 3)
	gateway := "10.10.10.1"
	if ipFamily(host) == 6 {
		gateway = "fe80::1"
	}
	path := []string{gateway, "172.16.0.1", "203.0.113.1", destination}
	if offline {
		result.Lines = []string{
			"1  10.10.10.1  0.82 ms（演示模拟）",
			"2  *  *  *",
			fmt.Sprintf("3  *  *  *  目标 %s 未响应（演示模拟）", host),
		}
		result.DurationMs = 3080
		result.Summary = "模拟结果：追踪在中间跳后超时，目标不可达。"
		result.Fields = []DiagnosticField{{Label: "观察到跳数", Value: "1"}, {Label: "目标响应", Value: "否"}}
		return result
	}
	hops := 2 + int(hash%3)
	if maxHops < hops {
		hops = maxHops
	}
	total := 0.0
	result.Lines = make([]string, 0, hops)
	for index := 0; index < hops; index++ {
		latency := numberFromFixed(0.4+float64(stableHash(fmt.Sprintf("%s:hop:%d", host, index))%1900)/100, 2)
		total += latency
		address := destination
		labelSuffix := "（演示模拟）"
		if index != hops-1 {
			address = path[index%(len(path)-1)]
		} else {
			labelSuffix = "（目标，演示模拟）"
		}
		label := fmt.Sprintf("%s  %s ms%s", address, toFixed(latency, 2), labelSuffix)
		result.Lines = append(result.Lines, fmt.Sprintf("%d  %s", index+1, label))
	}
	result.OK = true
	result.DurationMs = jsRound(total*3 + 12)
	result.Summary = fmt.Sprintf("模拟结果：经过 %d 跳到达 %s。", hops, host)
	result.Fields = []DiagnosticField{
		{Label: "观察到的跳数", Value: strconv.Itoa(hops)},
		{Label: "目标地址", Value: destination},
	}
	return result
}

func simulatedDNS(hostname string, recordType DnsRecordType, startedAt int64) DiagnosticResult {
	result := baseResult(ModeDemo, DiagnosticDNS, hostname, startedAt)
	hash := stableHash(string(recordType) + ":" + hostname)
	offline := isSimulatedOffline(hostname)
	records := []string{}
	if !offline {
		switch recordType {
		case DNSA:
			records = []string{simulatedIP(hostname, 0), simulatedIP(hostname, 2)}
		case DNSAAAA:
			records = []string{fmt.Sprintf("2001:db8::%x:%x", hash%0xffff, stableHash(hostname)%0xffff)}
		case DNSCNAME:
			records = []string{strings.Split(hostname, ".")[0] + "-edge.cdn.example."}
		case DNSMX:
			records = []string{fmt.Sprintf("10 mail1.%s.", hostname), fmt.Sprintf("20 mail2.%s.", hostname)}
		case DNSTXT:
			records = []string{`"v=spf1 include:mail.example -all"`, `"vantage-demo-verification=simulated"`}
		default:
			records = []string{fmt.Sprintf("ns1.%s.", hostname), fmt.Sprintf("ns2.%s.", hostname)}
		}
	}
	result.DurationMs = float64(4 + hash%86)
	result.OK = len(records) > 0
	if offline {
		result.Summary = fmt.Sprintf("模拟结果：%s 未找到 %s 记录。", hostname, recordType)
		result.Lines = []string{fmt.Sprintf("%s: NXDOMAIN（演示模拟）", recordType)}
		result.Error = strPtr("DOMAIN_NOT_FOUND")
	} else {
		result.Summary = fmt.Sprintf("模拟结果：解析到 %d 条 %s 记录。", len(records), recordType)
		result.Lines = append(result.Lines, records...)
	}
	result.Fields = []DiagnosticField{
		{Label: "记录类型", Value: string(recordType)},
		{Label: "记录数量", Value: strconv.Itoa(len(records))},
	}
	return result
}

func simulatedTCP(host string, port int, startedAt int64) DiagnosticResult {
	result := baseResult(ModeDemo, DiagnosticTCP, fmt.Sprintf("%s:%d", host, port), startedAt)
	hash := stableHash(fmt.Sprintf("tcp:%s:%d", host, port))
	offline := isSimulatedOffline(host) || port == 9
	commonOpen := false
	switch port {
	case 22, 53, 80, 443, 3000, 8006, 8080, 8443:
		commonOpen = true
	}
	open := !offline && (commonOpen || hash%4 != 0)
	status := "连接被拒绝或超时"
	line := fmt.Sprintf("TCP %s:%d 连接被拒绝（演示模拟）", host, port)
	if open {
		status = "开放 / 可建立连接"
		line = fmt.Sprintf("TCP %s:%d 可建立连接（演示模拟）", host, port)
	} else if offline {
		status = "不可达"
		line = fmt.Sprintf("目标 %s 不可达（演示模拟）", host)
	}
	result.Fields = []DiagnosticField{
		{Label: "目标主机", Value: host},
		{Label: "TCP 端口", Value: strconv.Itoa(port)},
		{Label: "连接状态", Value: status},
	}
	result.Lines = []string{line}
	if open {
		result.DurationMs = numberFromFixed(0.8+float64(hash%4200)/100, 2)
		result.Fields = append(result.Fields, DiagnosticField{Label: "连接耗时", Value: formatNumber(result.DurationMs) + " ms"})
		result.OK = true
		result.Summary = fmt.Sprintf("模拟结果：%s:%d 可以建立 TCP 连接。", host, port)
		return result
	}
	if offline {
		result.DurationMs = 2000
		result.Summary = fmt.Sprintf("模拟结果：%s 不可达。", host)
		result.Error = strPtr("HOST_UNREACHABLE")
	} else {
		result.DurationMs = float64(34 + hash%1100)
		result.Summary = fmt.Sprintf("模拟结果：%s:%d 未开放。", host, port)
		result.Error = strPtr("CONNECTION_REFUSED")
	}
	return result
}

// ── Live probes from the Vantage console host ──────────────────────────────────────────────

func outputLines(output string, limit int) []string {
	normalized := strings.ReplaceAll(output, "\r\n", "\n")
	lines := make([]string, 0, limit)
	for _, line := range strings.Split(normalized, "\n") {
		line = strings.TrimRightFunc(line, unicode.IsSpace)
		if line == "" {
			continue
		}
		lines = append(lines, line)
		if len(lines) >= limit {
			break
		}
	}
	return lines
}

type PingStats struct {
	Received    int
	LossPercent float64
	RTTs        []float64
}

var (
	pingRTTTimePattern = regexp.MustCompile(`(?i)(?:time|時間)\s*[=<]\s*(\d+(?:\.\d+)?)\s*ms`)
	pingRTTLinePattern = regexp.MustCompile(`(?i)\bTTL\s*=\s*\d+`)
	pingRTTFallback    = regexp.MustCompile(`(?i)[=<]\s*(\d+(?:\.\d+)?)\s*ms\b`)
	pingReceivedOne    = regexp.MustCompile(`(?i)(?:Received|受信)\s*=\s*(\d+)`)
	pingReceivedTwo    = regexp.MustCompile(`(?i)(\d+)\s+(?:packets\s+)?received`)
	pingReceivedThree  = regexp.MustCompile(`(\d+)\s+受信`)
	pingLossOne        = regexp.MustCompile(`(?i)(\d+(?:\.\d+)?)%\s*(?:packet\s+)?loss`)
	pingLossTwo        = regexp.MustCompile(`(\d+(?:\.\d+)?)%\s*の損失`)
	pingLossThree      = regexp.MustCompile(`(?i)(\d+(?:\.\d+)?)%\s+packet\s+loss`)
)

func firstNumber(pattern *regexp.Regexp, text string) (float64, bool) {
	match := pattern.FindStringSubmatch(text)
	if len(match) < 2 {
		return 0, false
	}
	value, err := strconv.ParseFloat(match[1], 64)
	return value, err == nil
}

// ParsePingOutput extracts replies, loss and RTTs from English/Japanese/Chinese native ping text.
func ParsePingOutput(output string, fallbackSent int) PingStats {
	rtts := []float64{}
	for _, match := range pingRTTTimePattern.FindAllStringSubmatch(output, -1) {
		if len(match) >= 2 {
			if value, err := strconv.ParseFloat(match[1], 64); err == nil {
				rtts = append(rtts, value)
			}
		}
	}
	normalized := strings.ReplaceAll(output, "\r\n", "\n")
	replyLines := []string{}
	for _, line := range strings.Split(normalized, "\n") {
		if pingRTTLinePattern.MatchString(line) {
			replyLines = append(replyLines, line)
		}
	}
	if len(rtts) == 0 {
		for _, line := range replyLines {
			if value, ok := firstNumber(pingRTTFallback, line); ok {
				rtts = append(rtts, value)
			}
		}
	}
	received := 0
	hasReceived := false
	for _, pattern := range []*regexp.Regexp{pingReceivedOne, pingReceivedTwo, pingReceivedThree} {
		if value, ok := firstNumber(pattern, output); ok {
			received, hasReceived = int(value), true
			break
		}
	}
	if !hasReceived {
		received = len(replyLines)
		if received == 0 {
			received = len(rtts)
		}
	}
	lossPercent := 0.0
	hasLoss := false
	for _, pattern := range []*regexp.Regexp{pingLossOne, pingLossTwo, pingLossThree} {
		if value, ok := firstNumber(pattern, output); ok {
			lossPercent, hasLoss = value, true
			break
		}
	}
	if !hasLoss {
		lossPercent = jsRound((float64(fallbackSent-received)/float64(fallbackSent))*10000) / 100
	}
	return PingStats{Received: received, LossPercent: lossPercent, RTTs: rtts}
}

func runFailureFlags(outcome CommandOutcome, runErr error) (missing, timedOut bool) {
	missing = outcome.Missing || errors.Is(runErr, exec.ErrNotFound) || errors.Is(runErr, fs.ErrNotExist)
	timedOut = outcome.TimedOut || errors.Is(runErr, context.DeadlineExceeded)
	return missing, timedOut
}

func (s *DiagnosticsService) livePing(ctx context.Context, host string, count int, startedAt int64) DiagnosticResult {
	result := baseResult(ModeLive, DiagnosticPing, host, startedAt)
	args := []string{"-n", "-c", strconv.Itoa(count), "-W", "2", host}
	switch s.platform {
	case "windows":
		args = []string{"-n", strconv.Itoa(count), "-w", "2000", host}
	case "darwin":
		args = []string{"-n", "-c", strconv.Itoa(count), "-W", "2000", host}
	}
	executable := ResolveSystemExecutable(SystemPing, ExecutableResolveOptions{
		Platform: s.platform, Env: s.env, FileExists: s.fileExists,
	})
	outcome := CommandOutcome{Missing: executable == ""}
	var runErr error
	if executable != "" {
		outcome, runErr = s.runner.Run(ctx, executable, args, s.pingTimeout)
	}
	missing, timedOut := runFailureFlags(outcome, runErr)
	result.DurationMs = float64(s.nowMillis() - startedAt)
	result.Lines = outputLines(outcome.Stdout, 20)
	if missing {
		result.Error = strPtr("PING_UNAVAILABLE")
		result.Summary = "控制台服务器无法执行 ping 命令。"
		return result
	}
	if timedOut {
		result.Error = strPtr("TIMEOUT")
		result.Summary = "探测超时，未在限定时间内完成。"
		return result
	}
	parsed := ParsePingOutput(outcome.Stdout, count)
	var sum float64
	for _, value := range parsed.RTTs {
		sum += value
	}
	var avg *float64
	if len(parsed.RTTs) > 0 {
		value := sum / float64(len(parsed.RTTs))
		avg = &value
	}
	result.Fields = []DiagnosticField{
		{Label: "发送", Value: strconv.Itoa(count)},
		{Label: "收到", Value: strconv.Itoa(parsed.Received)},
		{Label: "丢包率", Value: formatNumber(parsed.LossPercent) + "%"},
	}
	if avg != nil {
		result.Fields = append(result.Fields, DiagnosticField{Label: "平均 RTT", Value: toFixed(*avg, 2) + " ms"})
	}
	if len(parsed.RTTs) > 0 {
		minimum, maximum := parsed.RTTs[0], parsed.RTTs[0]
		for _, value := range parsed.RTTs[1:] {
			if value < minimum {
				minimum = value
			}
			if value > maximum {
				maximum = value
			}
		}
		result.Fields = append(result.Fields, DiagnosticField{
			Label: "最小 / 最大 RTT",
			Value: toFixed(minimum, 2) + " / " + toFixed(maximum, 2) + " ms",
		})
	}
	result.OK = parsed.Received > 0 && (outcome.ExitCode == 0 || (outcome.ExitCode == 1 && parsed.LossPercent < 100))
	if result.OK {
		averageText := ""
		if avg != nil {
			averageText = "，平均 " + toFixed(*avg, 2) + " ms"
		}
		result.Summary = fmt.Sprintf("%s 回复 %d/%d 个探测，丢包率 %s%%%s。", host, parsed.Received, count, formatNumber(parsed.LossPercent), averageText)
		result.Error = nil
	} else {
		lossText := ""
		if parsed.LossPercent == 100 {
			lossText = "（100% 丢包）"
		}
		result.Summary = fmt.Sprintf("%s 未响应 ICMP 探测%s。", host, lossText)
		result.Error = strPtr("NO_REPLY")
	}
	return result
}

func (s *DiagnosticsService) liveTraceroute(ctx context.Context, host string, maxHops int, startedAt int64) DiagnosticResult {
	result := baseResult(ModeLive, DiagnosticTraceroute, host, startedAt)
	win := s.platform == "windows"
	args := []string{"-n", "-m", strconv.Itoa(maxHops), "-w", "1", "-q", "1", host}
	if win {
		args = []string{"-d", "-h", strconv.Itoa(maxHops), "-w", "1000", host}
	}
	executable := ResolveSystemExecutable(SystemTraceroute, ExecutableResolveOptions{
		Platform: s.platform, Env: s.env, FileExists: s.fileExists,
	})
	outcome := CommandOutcome{Missing: executable == ""}
	var runErr error
	if executable != "" {
		outcome, runErr = s.runner.Run(ctx, executable, args, s.tracerouteTimeout)
	}
	missing, timedOut := runFailureFlags(outcome, runErr)
	result.DurationMs = float64(s.nowMillis() - startedAt)
	result.Lines = outputLines(outcome.Stdout, 32)
	if missing {
		result.Error = strPtr("TRACEROUTE_UNAVAILABLE")
		if win {
			result.Summary = "控制台服务器未找到 tracert 命令。"
		} else {
			result.Summary = "控制台服务器未安装 traceroute 命令，无法执行路径追踪。"
		}
		return result
	}
	if timedOut {
		result.Error = strPtr("TIMEOUT")
		result.Summary = "路径追踪超时，仅返回已观察到的输出。"
		return result
	}
	hopPattern := regexp.MustCompile(`^\s*\d+\s+`)
	hops := 0
	for _, line := range result.Lines {
		if hopPattern.MatchString(line) {
			hops++
		}
	}
	exitCode := "未知"
	if outcome.ExitCode >= 0 {
		exitCode = strconv.Itoa(outcome.ExitCode)
	}
	result.Fields = []DiagnosticField{
		{Label: "最大跳数", Value: strconv.Itoa(maxHops)},
		{Label: "观察到跳数", Value: strconv.Itoa(hops)},
		{Label: "退出码", Value: exitCode},
	}
	result.OK = hops > 0 && outcome.ExitCode == 0
	if hops > 0 {
		result.Summary = fmt.Sprintf("路径追踪完成，输出包含 %d 跳；请结合逐跳延迟与超时标记判断路径。", hops)
	} else {
		result.Summary = "未观察到有效路由跳，目标可能不可达或 traceroute 被过滤。"
	}
	if result.OK {
		result.Error = nil
	} else {
		result.Error = strPtr("TRACE_INCOMPLETE")
	}
	return result
}

func dnsErrorCode(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "ETIMEOUT"
	}
	if errors.Is(err, context.Canceled) {
		return "ECANCELED"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsTimeout {
			return "ETIMEOUT"
		}
		if dnsErr.IsNotFound {
			return "ENOTFOUND"
		}
	}
	return "DNS_ERROR"
}

func (s *DiagnosticsService) liveDNS(ctx context.Context, hostname string, recordType DnsRecordType, startedAt int64) DiagnosticResult {
	result := baseResult(ModeLive, DiagnosticDNS, hostname, startedAt)
	lookupCtx, cancel := context.WithTimeout(ctx, s.dnsTimeout)
	defer cancel()
	records := []string{}
	var lookupErr error
	switch recordType {
	case DNSA, DNSAAAA:
		network := "ip4"
		if recordType == DNSAAAA {
			network = "ip6"
		}
		var addresses []net.IP
		addresses, lookupErr = s.resolver.LookupIP(lookupCtx, network, hostname)
		if lookupErr == nil {
			records = make([]string, 0, len(addresses))
			for _, address := range addresses {
				records = append(records, address.String())
			}
		}
	case DNSCNAME:
		var cname string
		cname, lookupErr = s.resolver.LookupCNAME(lookupCtx, hostname)
		if lookupErr == nil && cname != "" {
			// Go returns the queried host as canonical when no alias exists; Node's resolveCname reports ENODATA.
			if !strings.EqualFold(strings.TrimSuffix(cname, "."), hostname) {
				records = []string{cname}
			}
		}
	case DNSMX:
		var mail []*net.MX
		mail, lookupErr = s.resolver.LookupMX(lookupCtx, hostname)
		if lookupErr == nil {
			records = make([]string, 0, len(mail))
			for _, item := range mail {
				records = append(records, fmt.Sprintf("%d %s", item.Pref, item.Host))
			}
		}
	case DNSTXT:
		records, lookupErr = s.resolver.LookupTXT(lookupCtx, hostname)
		if records == nil {
			records = []string{}
		}
	case DNSNS:
		var nameservers []*net.NS
		nameservers, lookupErr = s.resolver.LookupNS(lookupCtx, hostname)
		if lookupErr == nil {
			records = make([]string, 0, len(nameservers))
			for _, item := range nameservers {
				records = append(records, item.Host)
			}
		}
	}
	result.DurationMs = float64(s.nowMillis() - startedAt)
	if lookupErr != nil {
		code := dnsErrorCode(lookupErr)
		result.Error = strPtr(code)
		if code == "ENOTFOUND" || code == "ENODATA" {
			result.Summary = fmt.Sprintf("%s 没有可用的 %s 记录。", hostname, recordType)
		} else {
			result.Summary = fmt.Sprintf("DNS 查询失败（%s）。", code)
		}
		return result
	}
	result.OK = len(records) > 0
	result.Fields = []DiagnosticField{
		{Label: "记录类型", Value: string(recordType)},
		{Label: "记录数量", Value: strconv.Itoa(len(records))},
	}
	limit := len(records)
	if limit > 50 {
		limit = 50
	}
	result.Lines = append([]string{}, records[:limit]...)
	result.Summary = fmt.Sprintf("从控制台服务器系统 DNS 解析到 %d 条 %s 记录。", len(records), recordType)
	if !result.OK {
		result.Error = strPtr("NO_RECORDS")
	}
	return result
}

func tcpErrorCode(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "ETIMEDOUT"
	}
	if errors.Is(err, context.Canceled) {
		return "ECANCELED"
	}
	var networkErr net.Error
	if errors.As(err, &networkErr) && networkErr.Timeout() {
		return "ETIMEDOUT"
	}
	message := strings.ToLower(err.Error())
	switch {
	case strings.Contains(message, "connection refused"), strings.Contains(message, "actively refused"), strings.Contains(message, "econnrefused"):
		return "ECONNREFUSED"
	case strings.Contains(message, "network is unreachable"), strings.Contains(message, "enetunreach"):
		return "ENETUNREACH"
	case strings.Contains(message, "no route to host"), strings.Contains(message, "host is unreachable"), strings.Contains(message, "ehostunreach"), strings.Contains(message, "unreachable"):
		return "EHOSTUNREACH"
	case strings.Contains(message, "timed out"), strings.Contains(message, "timeout"):
		return "ETIMEDOUT"
	default:
		return "CONNECT_ERROR"
	}
}

func (s *DiagnosticsService) liveTCP(ctx context.Context, host string, port int) DiagnosticResult {
	target := fmt.Sprintf("%s:%d", host, port)
	result := baseResult(ModeLive, DiagnosticTCP, target, 0)
	start := s.now()
	result.StartedAt = start.UnixMilli()
	address := net.JoinHostPort(host, strconv.Itoa(port))
	dialCtx, cancel := context.WithTimeout(ctx, s.tcpTimeout)
	defer cancel()
	conn, dialErr := s.dialContext(dialCtx, "tcp", address)
	if conn != nil {
		_ = conn.Close()
	}
	elapsed := float64(s.now().Sub(start)) / float64(time.Millisecond)
	if elapsed < 0 {
		elapsed = 0
	}
	result.DurationMs = numberFromFixed(elapsed, 2)
	ok := dialErr == nil
	code := tcpErrorCode(dialErr)
	status := "未建立连接"
	line := fmt.Sprintf("连接 %s 失败：%s", target, code)
	if ok {
		status = "开放 / 可建立连接"
		line = fmt.Sprintf("已与 %s 建立 TCP 连接，随后主动关闭探测套接字。", target)
		result.Summary = fmt.Sprintf("%s 可以建立 TCP 连接，握手耗时 %s ms。", target, formatNumber(result.DurationMs))
		result.Error = nil
	} else {
		result.Summary = fmt.Sprintf("%s 无法建立 TCP 连接（%s）。", target, code)
		result.Error = strPtr(code)
	}
	result.OK = ok
	result.Fields = []DiagnosticField{
		{Label: "目标主机", Value: host},
		{Label: "TCP 端口", Value: strconv.Itoa(port)},
		{Label: "连接状态", Value: status},
		{Label: "耗时", Value: formatNumber(result.DurationMs) + " ms"},
	}
	result.Lines = []string{line}
	return result
}
