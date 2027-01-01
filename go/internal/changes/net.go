package changes

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// ipFamily mirrors Node's isIP(): 4 for IPv4, 6 for IPv6 (including IPv4-mapped), 0 otherwise.
func ipFamily(s string) int {
	if s == "" {
		return 0
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return 0
	}
	if addr.Is4() {
		return 4
	}
	return 6
}

func ipv4ToInt(ip string) (uint32, bool) {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is4() {
		return 0, false
	}
	b := addr.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]), true
}

func intToIpv4(n uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", n>>24, (n>>16)&255, (n>>8)&255, n&255)
}

type parsedCidr struct {
	ip         string
	prefix     int
	network    uint32
	broadcast  uint32
	normalized string
}

func parseIpv4Cidr(cidr string) (parsedCidr, bool) {
	parts := strings.Split(strings.TrimSpace(cidr), "/")
	if len(parts) != 2 || len(parts[1]) < 1 || len(parts[1]) > 2 || !allDigits(parts[1]) {
		return parsedCidr{}, false
	}
	ipInt, ok := ipv4ToInt(parts[0])
	if !ok {
		return parsedCidr{}, false
	}
	prefix, err := strconv.Atoi(parts[1])
	if err != nil || prefix < 0 || prefix > 32 {
		return parsedCidr{}, false
	}
	var mask uint32
	if prefix != 0 {
		mask = ^uint32(0) << (32 - prefix)
	}
	network := ipInt & mask
	broadcast := network | ^mask
	return parsedCidr{
		ip:         parts[0],
		prefix:     prefix,
		network:    network,
		broadcast:  broadcast,
		normalized: fmt.Sprintf("%s/%d", intToIpv4(network), prefix),
	}, true
}

func normalizeIpv4Cidr(value string) (string, bool) {
	parsed, ok := parseIpv4Cidr(value)
	if !ok {
		return "", false
	}
	return parsed.normalized, true
}

func ipv4InCidr(ip, cidr string) bool {
	ipInt, ok := ipv4ToInt(ip)
	if !ok {
		return false
	}
	parsed, ok := parseIpv4Cidr(cidr)
	if !ok {
		return false
	}
	var mask uint32
	if parsed.prefix != 0 {
		mask = ^uint32(0) << (32 - parsed.prefix)
	}
	return ipInt&mask == parsed.network
}

func isValidIpv4(value string) bool {
	_, ok := ipv4ToInt(strings.TrimSpace(value))
	return ok
}

func isValidHostAddress(value string) bool {
	if value == "" {
		return true
	}
	if strings.Contains(value, "/") {
		_, ok := parseIpv4Cidr(value)
		return ok
	}
	return isValidIpv4(value)
}

func isValidNextHop(value string) bool {
	n, ok := ipv4ToInt(value)
	if !ok {
		return false
	}
	if n == 0 || n == 0xffffffff {
		return false
	}
	return n>>24 < 224
}

func normalizeMac(value string) (string, bool) {
	var compact strings.Builder
	for _, r := range value {
		switch {
		case r == '-' || r == ':' || r == '.':
			continue
		case r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '\v' || r == '\f':
			continue
		default:
			compact.WriteRune(r)
		}
	}
	up := strings.ToUpper(compact.String())
	if len(up) != 12 {
		return "", false
	}
	for i := 0; i < 12; i++ {
		if !isHexDigit(up[i]) {
			return "", false
		}
	}
	if up == "000000000000" || up == "FFFFFFFFFFFF" {
		return "", false
	}
	first, _ := strconv.ParseUint(up[:2], 16, 8)
	if first&1 == 1 {
		return "", false
	}
	parts := make([]string, 0, 6)
	for i := 0; i < 12; i += 2 {
		parts = append(parts, up[i:i+2])
	}
	return strings.Join(parts, ":"), true
}

func isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'A' && b <= 'F') || (b >= 'a' && b <= 'f')
}

var (
	wireGuardKeyPattern = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)
	hostnameLabel       = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	peerNamePattern     = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,31}$`)
	wgIfacePattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	aliasNamePattern    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,39}$`)
	dhcpHostnamePattern = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,30}[a-zA-Z0-9])?$`)
	reservedDescPrefix  = regexp.MustCompile(`(?i)^\[VP:(?:sec|client|schedule|dnat):`)
)

// ValidateWireGuardKey reports whether text is a base64-encoded, non-zero 32-byte key.
func ValidateWireGuardKey(text string) bool {
	if !wireGuardKeyPattern.MatchString(text) {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(raw) != 32 {
		return false
	}
	for _, b := range raw {
		if b != 0 {
			return true
		}
	}
	return false
}

// DeriveWireGuardPublicKey computes the Curve25519 public key for a private key.
func DeriveWireGuardPublicKey(privateKey string) (string, error) {
	if !ValidateWireGuardKey(privateKey) {
		return "", errors.New("无效的 WireGuard 私钥。")
	}
	raw, err := base64.StdEncoding.DecodeString(privateKey)
	if err != nil {
		return "", errors.New("无效的 WireGuard 私钥。")
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", errors.New("无效的 WireGuard 私钥。")
	}
	return base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

// GenerateWireGuardKeyPair creates a fresh X25519 key pair encoded like `wg genkey`.
func GenerateWireGuardKeyPair() (publicKey string, privateKey string, err error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()),
		base64.StdEncoding.EncodeToString(key.Bytes()), nil
}

// randomUUID returns a random RFC 4122 version 4 UUID string.
func randomUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("changes: crypto/rand failed: " + err.Error())
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
