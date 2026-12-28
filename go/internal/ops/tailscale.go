package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

const defaultTailscaleTimeout = 6 * time.Second

const (
	tailscaleLiveNote = "Tailscale 状态由安装 Vantage 的控制台主机读取，不是 VyOS 配置 API；Vantage 必须与 tailscaled 同机运行并具有 CLI/socket 权限。"
	tailscaleDemoNote = "演示数据：由合成 Tailscale 状态生成，未连接真实 tailscaled 或 tailnet。"
)

type TailscaleConfig struct {
	Mode       Mode
	Bin        string
	Timeout    time.Duration
	Clock      func() time.Time
	Runner     CommandRunner
	Platform   string
	Env        map[string]string
	FileExists func(string) bool
}

type TailscaleService struct {
	mode       Mode
	bin        string
	timeout    time.Duration
	clock      func() time.Time
	runner     CommandRunner
	platform   string
	env        map[string]string
	fileExists func(string) bool
}

func NewTailscaleService(cfg TailscaleConfig) *TailscaleService {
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
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTailscaleTimeout
	}
	return &TailscaleService{
		mode:       mode,
		bin:        cfg.Bin,
		timeout:    timeout,
		clock:      clock,
		runner:     runner,
		platform:   platformName(platform),
		env:        env,
		fileExists: cfg.FileExists,
	}
}

// DemoTailscaleStatus builds the seeded synthetic tailnet relative to fetchedAt (Unix milliseconds).
func DemoTailscaleStatus(fetchedAt int64) TailscaleStatus {
	const second = int64(1000)
	const hour = 3600 * second
	const day = 86400 * second
	self := TailscaleNode{
		ID: "self-edge-gw", HostName: "edge-gw", DNSName: "edge-gw.lab-vantage.ts.net.",
		IPs: []string{"100.101.102.103", "fd7a:115c:a1e0::1"}, OS: "linux", Online: true,
		ExitNode: false, ExitNodeOption: true, LastSeenAt: nil, LastHandshakeAt: int64Ptr(fetchedAt - 8*second),
		RxBytes: floatPtr(18420000), TxBytes: floatPtr(31980000), Relay: strPtr("tok"), CurrentAddress: strPtr("198.51.100.10:41641"),
		Tags: []string{"tag:router"}, KeyExpiryAt: int64Ptr(fetchedAt + 163*day),
	}
	peers := []TailscaleNode{
		{
			ID: "peer-laptop", HostName: "laptop-chen", DNSName: "laptop-chen.lab-vantage.ts.net.",
			IPs: []string{"100.101.102.104"}, OS: "windows", Online: true, ExitNode: false, ExitNodeOption: false,
			LastSeenAt: nil, LastHandshakeAt: int64Ptr(fetchedAt - 23*second),
			RxBytes: floatPtr(7380000), TxBytes: floatPtr(12910000), Relay: strPtr("tok"), CurrentAddress: strPtr("198.51.100.22:51820"),
			Tags: []string{}, KeyExpiryAt: int64Ptr(fetchedAt + 92*day),
		},
		{
			ID: "peer-nas", HostName: "nas-backup", DNSName: "nas-backup.lab-vantage.ts.net.",
			IPs: []string{"100.101.102.118"}, OS: "linux", Online: true, ExitNode: false, ExitNodeOption: false,
			LastSeenAt: nil, LastHandshakeAt: int64Ptr(fetchedAt - 71*second),
			RxBytes: floatPtr(44120000), TxBytes: floatPtr(8820000), Relay: strPtr("hkg"), CurrentAddress: strPtr("203.0.113.50:41641"),
			Tags: []string{"tag:nas"}, KeyExpiryAt: int64Ptr(fetchedAt + 41*day),
		},
		{
			ID: "peer-phone", HostName: "phone-lin", DNSName: "phone-lin.lab-vantage.ts.net.",
			IPs: []string{"100.101.102.126"}, OS: "iOS", Online: false, ExitNode: false, ExitNodeOption: false,
			LastSeenAt: int64Ptr(fetchedAt - 3*hour), LastHandshakeAt: int64Ptr(fetchedAt - 3*hour),
			RxBytes: floatPtr(512000), TxBytes: floatPtr(1260000), Relay: nil, CurrentAddress: nil,
			Tags: []string{}, KeyExpiryAt: int64Ptr(fetchedAt + 118*day),
		},
	}
	return TailscaleStatus{
		Mode: ModeDemo, Source: "demo-simulator", Simulated: true, Available: true,
		Version: strPtr("1.78.1-simulated"), BackendState: TailscaleRunning,
		TailnetName: strPtr("lab-vantage.ts.net"), MagicDNSSuffix: strPtr("lab-vantage.ts.net"),
		Account: strPtr("ops@lab.example"), Self: &self, Peers: peers, Health: []string{},
		Error: nil, FetchedAt: fetchedAt, Notes: []string{tailscaleDemoNote},
	}
}

func liveTailscaleBase(fetchedAt int64) TailscaleStatus {
	return TailscaleStatus{
		Mode: ModeLive, Source: "console-host", Simulated: false, Available: false,
		Version: nil, BackendState: TailscaleUnavailable, TailnetName: nil, MagicDNSSuffix: nil,
		Account: nil, Self: nil, Peers: []TailscaleNode{}, Health: []string{}, Error: nil,
		FetchedAt: fetchedAt, Notes: []string{tailscaleLiveNote},
	}
}

// Status returns demo data or runs the fixed read-only `tailscale status --json` command.
func (s *TailscaleService) Status(ctx context.Context) TailscaleStatus {
	if ctx == nil {
		ctx = context.Background()
	}
	fetchedAt := s.clock().UnixMilli()
	if s.mode == ModeDemo {
		return DemoTailscaleStatus(fetchedAt)
	}
	base := liveTailscaleBase(fetchedAt)
	rawBin := s.bin
	if rawBin == "" || len(rawBin) > 260 || strings.ContainsAny(rawBin, "\x00\r\n") {
		base.Error = strPtr("TAILSCALE_BIN 配置无效。")
		return base
	}
	bin := strings.TrimSpace(rawBin)
	if bin == "" || (!isAbsoluteFor(s.platform, bin) && !bareExecutablePattern(bin)) {
		base.Error = strPtr("TAILSCALE_BIN 配置无效：请指定可执行文件绝对路径或命令名。")
		return base
	}
	executable := ResolveTailscaleExecutable(bin, ExecutableResolveOptions{
		Platform: s.platform, Env: s.env, FileExists: s.fileExists,
	})
	if executable == "" {
		base.Error = strPtr("控制台主机未找到 tailscale 命令，可能未安装或不在标准系统目录；请通过 TAILSCALE_BIN 指定可执行文件绝对路径。")
		return base
	}
	outcome, runErr := s.runner.Run(ctx, executable, []string{"status", "--json"}, s.timeout)
	missing, timedOut := runFailureFlags(outcome, runErr)
	if missing {
		base.Error = strPtr("控制台主机未找到 tailscale 命令，可能未安装；请检查 TAILSCALE_BIN 绝对路径。")
		return base
	}
	if timedOut {
		base.Error = strPtr("Tailscale 状态查询超时。")
		return base
	}
	if outcome.PermissionDenied || errors.Is(runErr, fs.ErrPermission) {
		base.Error = strPtr("无权执行 tailscale 命令或访问 tailscaled socket。")
		return base
	}
	if runErr != nil || outcome.ExitCode != 0 {
		base.Error = strPtr("无法从本机 tailscaled 读取状态（需要已登录且守护进程正在运行）。")
		return base
	}
	parsed, err := ParseTailscaleStatus([]byte(outcome.Stdout), fetchedAt)
	if err != nil {
		base.Error = strPtr("tailscale status 返回了无法解析的内容。")
		return base
	}
	parsed.Notes = append([]string(nil), base.Notes...)
	return parsed
}

// TailscaleForRole hides tailnet account identity and public peer endpoints from non-admin callers.
func TailscaleForRole(status TailscaleStatus, admin bool) TailscaleStatus {
	if admin {
		return status
	}
	redacted := status
	redacted.Account = nil
	if status.Self != nil {
		self := *status.Self
		self.CurrentAddress = nil
		redacted.Self = &self
	}
	redacted.Peers = make([]TailscaleNode, len(status.Peers))
	for index, peer := range status.Peers {
		peer.CurrentAddress = nil
		redacted.Peers[index] = peer
	}
	return redacted
}

// ── tailscale status --json parser ─────────────────────────────────────────────────────────

func parseRawObject(raw []byte) (map[string]json.RawMessage, bool) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed[0] != '{' {
		return nil, false
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &object); err != nil || object == nil {
		return nil, false
	}
	return object, true
}

func recordOf(raw json.RawMessage) map[string]json.RawMessage {
	object, ok := parseRawObject(raw)
	if !ok {
		return nil
	}
	return object
}

func rawString(raw json.RawMessage) *string {
	if len(raw) == 0 {
		return nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil || value == "" {
		return nil
	}
	return &value
}

func rawStringList(raw json.RawMessage) []string {
	result := []string{}
	if len(raw) == 0 {
		return result
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return result
	}
	for _, item := range items {
		value := rawString(item)
		if value == nil {
			continue
		}
		result = append(result, *value)
		if len(result) >= 64 {
			break
		}
	}
	return result
}

func rawNumber(raw json.RawMessage) *float64 {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var value float64
	if err := json.Unmarshal([]byte(trimmed), &value); err != nil || math.IsNaN(value) || math.IsInf(value, 0) {
		return nil
	}
	return &value
}

func rawTimestamp(raw json.RawMessage) *int64 {
	value := rawString(raw)
	if value == nil || strings.HasPrefix(*value, "0001-01-01") {
		return nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, *value)
	if err != nil {
		return nil
	}
	millis := parsed.UnixMilli()
	return &millis
}

func rawBool(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var value bool
	if err := json.Unmarshal(raw, &value); err != nil {
		return false
	}
	return value
}

func rawTruthy(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" || trimmed == "false" || trimmed == "0" {
		return false
	}
	if strings.HasPrefix(trimmed, `"`) {
		var value string
		return json.Unmarshal([]byte(trimmed), &value) == nil && value != ""
	}
	return true
}

func truncateRunes(value string, limit int) string {
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit])
}

func parseTailscaleNode(raw json.RawMessage) TailscaleNode {
	value := recordOf(raw)
	id := ""
	if parsed := rawString(value["ID"]); parsed != nil {
		id = *parsed
	} else if key := rawString(value["PublicKey"]); key != nil {
		id = truncateRunes(*key, 16)
	}
	if id == "" {
		id = "unknown"
	}
	hostName := "unknown"
	if parsed := rawString(value["HostName"]); parsed != nil {
		hostName = *parsed
	}
	dnsName := ""
	if parsed := rawString(value["DNSName"]); parsed != nil {
		dnsName = *parsed
	}
	operatingSystem := "unknown"
	if parsed := rawString(value["OS"]); parsed != nil {
		operatingSystem = *parsed
	}
	online := rawBool(value["Online"])
	var lastSeenAt *int64
	if !online {
		lastSeenAt = rawTimestamp(value["LastSeen"])
	}
	return TailscaleNode{
		ID:              id,
		HostName:        hostName,
		DNSName:         dnsName,
		IPs:             rawStringList(value["TailscaleIPs"]),
		OS:              operatingSystem,
		Online:          online,
		ExitNode:        rawBool(value["ExitNode"]),
		ExitNodeOption:  rawBool(value["ExitNodeOption"]),
		LastSeenAt:      lastSeenAt,
		LastHandshakeAt: rawTimestamp(value["LastHandshake"]),
		RxBytes:         rawNumber(value["RxBytes"]),
		TxBytes:         rawNumber(value["TxBytes"]),
		Relay:           rawString(value["Relay"]),
		CurrentAddress:  rawString(value["CurAddr"]),
		Tags:            rawStringList(value["Tags"]),
		KeyExpiryAt:     rawTimestamp(value["KeyExpiry"]),
	}
}

func jsValueKey(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	if value := rawNumber(raw); value != nil {
		return strconv.FormatFloat(*value, 'f', -1, 64)
	}
	if value := rawString(raw); value != nil {
		return *value
	}
	if trimmed == "true" || trimmed == "false" {
		return trimmed
	}
	return ""
}

func validTailscaleBackendState(raw string) TailscaleBackendState {
	switch TailscaleBackendState(raw) {
	case TailscaleRunning, TailscaleStarting, TailscaleStopped, TailscaleNeedsLogin, TailscaleNeedsMachineAuth, TailscaleNoState:
		return TailscaleBackendState(raw)
	default:
		return TailscaleUnknown
	}
}

// ParseTailscaleStatus converts raw `tailscale status --json` bytes into the bounded view model.
// Only allowlisted fields are read; keys, auth keys and unknown CLI fields are never copied.
func ParseTailscaleStatus(raw []byte, fetchedAt int64) (TailscaleStatus, error) {
	root, ok := parseRawObject(raw)
	if !ok {
		return TailscaleStatus{}, fmt.Errorf("tailscale status is not a JSON object")
	}
	backendRaw := "Unknown"
	if value := rawString(root["BackendState"]); value != nil {
		backendRaw = *value
	}
	var self *TailscaleNode
	if rawSelf, present := root["Self"]; present && rawTruthy(rawSelf) {
		node := parseTailscaleNode(rawSelf)
		self = &node
	}
	account := (*string)(nil)
	userMap := recordOf(root["User"])
	selfRaw := recordOf(root["Self"])
	if userMap != nil {
		userKey := jsValueKey(selfRaw["UserID"])
		if userKey != "" {
			if user := recordOf(userMap[userKey]); user != nil {
				account = rawString(user["LoginName"])
			}
		}
	}
	tailnet := recordOf(root["CurrentTailnet"])
	tailnetName := rawString(tailnet["Name"])
	if tailnetName == nil {
		tailnetName = rawString(root["MagicDNSSuffix"])
	}
	magicSuffix := rawString(tailnet["MagicDNSSuffix"])
	if magicSuffix == nil {
		magicSuffix = rawString(root["MagicDNSSuffix"])
	}
	version := rawString(root["Version"])
	if version == nil {
		version = rawString(root["ClientVersion"])
	}
	peers := []TailscaleNode{}
	if peerMap, isObject := parseRawObject(root["Peers"]); isObject {
		for _, peerRaw := range peerMap {
			peers = append(peers, parseTailscaleNode(peerRaw))
		}
	}
	sort.SliceStable(peers, func(i, j int) bool {
		if peers[i].Online != peers[j].Online {
			return peers[i].Online
		}
		if peers[i].HostName != peers[j].HostName {
			return peers[i].HostName < peers[j].HostName
		}
		return peers[i].ID < peers[j].ID
	})
	health := rawStringList(root["Health"])
	for index := range health {
		health[index] = truncateRunes(health[index], 180)
	}
	if len(health) > 6 {
		health = health[:6]
	}
	return TailscaleStatus{
		Mode:           ModeLive,
		Source:         "console-host",
		Simulated:      false,
		Available:      true,
		Version:        version,
		BackendState:   validTailscaleBackendState(backendRaw),
		TailnetName:    tailnetName,
		MagicDNSSuffix: magicSuffix,
		Account:        account,
		Self:           self,
		Peers:          peers,
		Health:         health,
		Error:          nil,
		FetchedAt:      fetchedAt,
		Notes:          []string{},
	}, nil
}
