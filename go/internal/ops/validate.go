package ops

import (
	"net/netip"
	"regexp"
	"strings"
	"unicode"
)

var hostnameLabelPattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

func ipFamily(value string) int {
	addr, err := netip.ParseAddr(value)
	if err != nil || addr.Zone() != "" {
		return 0
	}
	if addr.Is4() {
		return 4
	}
	return 6
}

// NormalizeDiagnosticHost accepts IP literals or RFC-style hostnames and returns the canonical
// lowercase form. Whitespace, shell metacharacters, leading dashes and malformed labels are rejected.
func NormalizeDiagnosticHost(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", validationError("请输入目标主机名或 IP 地址")
	}
	if len(value) > 253 {
		return "", validationError("目标长度不能超过 253 个字符")
	}
	value = strings.TrimSuffix(value, ".")
	if family := ipFamily(value); family != 0 {
		return strings.ToLower(value), nil
	}
	if value == "" || len(value) > 253 {
		return "", validationError("目标主机名或 IP 地址无效。")
	}
	labels := strings.Split(value, ".")
	for _, label := range labels {
		if !hostnameLabelPattern.MatchString(label) {
			return "", validationError("目标必须是有效的 IPv4/IPv6 地址或主机名（仅字母、数字、连字符与点）。")
		}
	}
	return strings.ToLower(value), nil
}

func normalizeDNSHostname(raw string) (string, error) {
	hostname, err := NormalizeDiagnosticHost(raw)
	if err != nil {
		return "", err
	}
	if ipFamily(hostname) != 0 {
		return "", validationError("DNS 记录查询请输入域名而不是 IP 地址。")
	}
	return hostname, nil
}

// NormalizeMAC canonicalizes colon-, dash-, dot- or whitespace-separated MAC input and accepts
// only non-zero, non-broadcast unicast addresses.
func NormalizeMAC(value string) (string, bool) {
	var compact strings.Builder
	for _, r := range strings.TrimSpace(value) {
		if r == '-' || r == ':' || r == '.' || unicode.IsSpace(r) {
			continue
		}
		compact.WriteRune(r)
	}
	hexValue := strings.ToUpper(compact.String())
	if len(hexValue) != 12 {
		return "", false
	}
	bytes := make([]byte, 6)
	for index := 0; index < 6; index++ {
		high, okHigh := hexNibble(hexValue[index*2])
		low, okLow := hexNibble(hexValue[index*2+1])
		if !okHigh || !okLow {
			return "", false
		}
		bytes[index] = high<<4 | low
	}
	allZero, allFF := true, true
	for _, b := range bytes {
		if b != 0 {
			allZero = false
		}
		if b != 0xff {
			allFF = false
		}
	}
	if allZero || allFF || bytes[0]&1 != 0 {
		return "", false
	}
	parts := make([]string, 6)
	const digits = "0123456789ABCDEF"
	for index, b := range bytes {
		parts[index] = string([]byte{digits[b>>4], digits[b&0x0f]})
	}
	return strings.Join(parts, ":"), true
}

func hexNibble(value byte) (byte, bool) {
	switch {
	case value >= '0' && value <= '9':
		return value - '0', true
	case value >= 'A' && value <= 'F':
		return value - 'A' + 10, true
	default:
		return 0, false
	}
}

const broadcastErrorMessage = "广播地址必须是以 .255 结尾的 IPv4 定向广播地址（如 192.168.1.255 或 10.10.10.255）；仅 255.255.255.255 可作为受限广播，禁止使用组播/保留（224.0.0.0/4、240.0.0.0/4）、回环（127.0.0.0/8）、未指定（0.0.0.0/8）及链路本地（169.254.0.0/16）地址。"

// ValidateDirectedBroadcast allows only limited broadcast or a directed .255 address outside
// multicast, reserved, loopback, unspecified and link-local ranges. Input is not trimmed.
func ValidateDirectedBroadcast(broadcast string) error {
	addr, err := netip.ParseAddr(broadcast)
	if err != nil || !addr.Is4() || addr.Zone() != "" || !strings.HasSuffix(broadcast, ".255") {
		return &Error{Status: 400, Code: "VALIDATION_ERROR", Message: broadcastErrorMessage}
	}
	octets := addr.As4()
	if octets == [4]byte{255, 255, 255, 255} {
		return nil
	}
	first, second := octets[0], octets[1]
	if first >= 224 || first == 127 || first == 0 || (first == 169 && second == 254) {
		return &Error{Status: 400, Code: "VALIDATION_ERROR", Message: broadcastErrorMessage}
	}
	return nil
}
