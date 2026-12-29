package hostfacts

import (
	"net/netip"
	"strings"
)

// normalizeMAC converts MAC-ish inputs (colon, hyphen, dotted or bare hex) to
// lower-case colon-separated form. It returns ok=false when the input is not a
// 6- or 8-byte link-layer address.
func normalizeMAC(raw string) (string, bool) {
	value := strings.ToLower(strings.TrimSpace(raw))
	value = strings.Trim(value, "\"")
	if value == "" {
		return "", false
	}
	hexOnly := value
	for _, sep := range []string{":", "-", "."} {
		hexOnly = strings.ReplaceAll(hexOnly, sep, "")
	}
	if len(hexOnly) != 12 && len(hexOnly) != 16 {
		return "", false
	}
	for _, r := range hexOnly {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return "", false
		}
	}
	var b strings.Builder
	for i := 0; i < len(hexOnly); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(hexOnly[i : i+2])
	}
	return b.String(), true
}

// canonicalIP returns the canonical text form of an IPv4/IPv6 address and its
// family ("ipv4" / "ipv6").
func canonicalIP(raw string) (string, string, bool) {
	value := strings.TrimSpace(raw)
	value = strings.Trim(value, "[]")
	if value == "" {
		return "", "", false
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return "", "", false
	}
	addr = addr.Unmap()
	family := "ipv6"
	if addr.Is4() {
		family = "ipv4"
	}
	return addr.String(), family, true
}

// familyRank orders IPv4 before IPv6.
func familyRank(family string) int {
	if family == "ipv6" {
		return 1
	}
	return 0
}

// safeFSName reports whether a single path element read from sysfs/procfs is
// safe to join into a fixture/rooted FS path.
func safeFSName(name string) bool {
	if name == "" || len(name) > 64 || name == "." || name == ".." {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '_' || r == '-' || r == '.':
		default:
			return false
		}
	}
	return true
}
