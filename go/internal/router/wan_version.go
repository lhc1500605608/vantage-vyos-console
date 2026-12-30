package router

import (
	"regexp"
	"strconv"
	"strings"
)

// WanVersionProfile summarizes observed VyOS version evidence and the PPPoE
// syntax found in the running configuration. It is advisory and read-only: it
// never rewrites configuration or claims that a feature is executable.
type WanVersionProfile struct {
	ObservedVersion       string   `json:"observedVersion"`
	VersionSource         string   `json:"versionSource"`
	Era                   string   `json:"era"`
	ExpectedDialect       string   `json:"expectedDialect"`
	ConfigDialect         string   `json:"configDialect"`
	DialectConflict       bool     `json:"dialectConflict"`
	LoadBalancingObserved bool     `json:"loadBalancingObserved"`
	Warnings              []string `json:"warnings"`
	Notice                string   `json:"notice"`
}

// The API may report either "VyOS 2026.11 scutum" or a bare "2026.11";
// legacy/rolling builds similarly appear with or without the VyOS prefix.
var vyosCalendarVersionPattern = regexp.MustCompile(`(?i)(?:^|\bvyos\s+)([0-9]{4})\.([0-9]{1,2})(?:\.[0-9]+)?(?:\b|$)`)
var vyosLegacyVersionPattern = regexp.MustCompile(`(?i)(?:^|\bvyos\s+)([0-9]+)\.([0-9]+)(?:\.[0-9]+)?(?:\b|$)`)
var vyosRollingTokenPattern = regexp.MustCompile(`(?i)\brolling\b`)

func sanitizeObservedVersion(raw string) string {
	clean := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' || r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, raw)
	clean = strings.Join(strings.Fields(clean), " ")
	runes := []rune(clean)
	if len(runes) > 96 {
		clean = string(runes[:96]) + "…"
	}
	return clean
}

func classifyVyosVersion(version string) (era, dialect string) {
	version = sanitizeObservedVersion(version)
	if m := vyosCalendarVersionPattern.FindStringSubmatch(version); len(m) == 3 {
		year, _ := strconv.Atoi(m[1])
		month, _ := strconv.Atoi(m[2])
		if year > 2026 || (year == 2026 && month >= 11) {
			return "calendar_2026_11_plus", "rolling"
		}
		return "rolling_1x", "rolling"
	}
	if m := vyosLegacyVersionPattern.FindStringSubmatch(version); len(m) == 3 {
		major, _ := strconv.Atoi(m[1])
		minor, _ := strconv.Atoi(m[2])
		if vyosRollingTokenPattern.MatchString(version) || major > 1 || (major == 1 && minor >= 4) {
			return "rolling_1x", "rolling"
		}
		return "legacy_1x", "legacy"
	}
	if vyosRollingTokenPattern.MatchString(version) {
		return "rolling_1x", "rolling"
	}
	return "unknown", "unknown"
}

func pppoeConfigDialect(config configMap) (dialect string, count int) {
	nodes := asObj(asObj(config["interfaces"])["pppoe"])
	count = len(nodes)
	if count == 0 {
		return "not_configured", 0
	}
	seenRolling, seenLegacy, seenMarker := false, false, false
	for _, raw := range nodes {
		node, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		for _, key := range []string{"no-default-route", "default-route-distance", "connect-on-demand", "idle-timeout", "holdoff"} {
			if has(node, key) {
				seenRolling = true
				seenMarker = true
			}
		}
		for _, key := range []string{"default-route", "dial-on-demand"} {
			if has(node, key) {
				seenLegacy = true
				seenMarker = true
			}
		}
		if auth, ok := node["authentication"].(map[string]any); ok {
			if has(auth, "username") {
				seenRolling = true
				seenMarker = true
			}
			if has(auth, "user") {
				seenLegacy = true
				seenMarker = true
			}
		}
		if ipv6, ok := node["ipv6"].(map[string]any); ok {
			if options := asObj(ipv6["dhcpv6-options"]); len(options) > 0 {
				seenRolling = true
				seenMarker = true
			}
			if address, ok := ipv6["address"].(map[string]any); ok && len(address) > 0 {
				seenRolling = true
				seenMarker = true
			}
		}
	}
	if !seenMarker {
		return "unknown", count
	}
	if seenRolling && seenLegacy {
		return "mixed", count
	}
	if seenRolling {
		return "rolling", count
	}
	return "legacy", count
}

// detectWanVersionProfile is a pure analyzer over observed version text and
// the running config. Only known key names are inspected; credential values
// and arbitrary fields are never copied into the result.
func detectWanVersionProfile(version string, config configMap) WanVersionProfile {
	observed := sanitizeObservedVersion(version)
	profile := WanVersionProfile{
		ObservedVersion: observed,
		Era:             "unknown",
		ExpectedDialect: "unknown",
		Warnings:        []string{},
		Notice:          "版本与语法证据仅用于说明兼容性，不代表已通过真实 VyOS 写入验证；WAN 保持只读，不迁移或改写配置。",
	}
	if observed != "" {
		profile.VersionSource = "vyos_info"
		profile.Era, profile.ExpectedDialect = classifyVyosVersion(observed)
	}
	var pppoeCount int
	profile.ConfigDialect, pppoeCount = pppoeConfigDialect(config)
	profile.LoadBalancingObserved = len(asObj(asObj(config["load-balancing"])["wan"])) > 0
	if profile.VersionSource == "" {
		if pppoeCount > 0 {
			profile.VersionSource = "config_only"
		} else {
			profile.VersionSource = "unavailable"
		}
	}
	if profile.ExpectedDialect != "unknown" {
		if pppoeCount > 0 && profile.ConfigDialect != "not_configured" && profile.ConfigDialect != "unknown" && profile.ConfigDialect != profile.ExpectedDialect {
			profile.DialectConflict = true
			profile.Warnings = append(profile.Warnings, "版本预期为 "+profile.ExpectedDialect+" 语法，但运行配置呈现 "+profile.ConfigDialect+" 特征；本控制台仅按原配置只读展示，不执行语法迁移。")
		}
	}
	if profile.VersionSource != "vyos_info" {
		profile.Warnings = append(profile.Warnings, "未取得 VyOS 版本：语法预期未知，仅能依据运行配置中的已知字段作提示，不推断版本特性。")
	}
	if pppoeCount > 0 && profile.ConfigDialect == "unknown" {
		profile.Warnings = append(profile.Warnings, "发现 PPPoE 会话，但未识别到可判定新旧语法的字段；该证据不足，不能确认版本兼容性。")
	}
	return profile
}
