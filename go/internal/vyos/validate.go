package vyos

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	MaxChanges          = 512
	MaxPathTokens       = 24
	MaxPathTokenBytes   = 128
	MaxValueBytes       = 2048
	MaxSummaryRunes     = 240
	MaxTotalChangeBytes = 4 << 20
)

var (
	pathTokenPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@%+,=~-]*$`)
	interfaceTypes   = map[string]bool{
		"ethernet": true, "wireguard": true, "loopback": true, "bridge": true,
		"bonding": true, "dummy": true, "pppoe": true, "openvpn": true,
		"tunnel": true, "vti": true, "vxlan": true, "wireless": true,
		"wwan": true, "l2tpeth": true, "sstpc": true, "wlan": true,
	}
	firewallChains = map[string]bool{"forward": true, "input": true, "output": true}
	firewallGroups = map[string]bool{
		"address-group": true, "network-group": true, "port-group": true, "mac-group": true,
	}
	// Interface writes are restricted to generated Vantage names so a guardd
	// request cannot target arbitrary pre-existing interfaces of those types.
	dummyWriteName  = regexp.MustCompile(`^dum(?:0|[1-9][0-9]{0,3})$`)
	bridgeWriteName = regexp.MustCompile(`^br(?:0|[1-9][0-9]{0,3})$`)
	ifaceWriteName  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,23}$`)
)

func normalizeSummary(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("summary is required")
	}
	if utf8.RuneCountInString(s) > MaxSummaryRunes {
		return "", fmt.Errorf("summary exceeds %d characters", MaxSummaryRunes)
	}
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' || unicode.IsControl(r) {
			return "", errors.New("summary must not contain control characters")
		}
	}
	return s, nil
}

// NormalizeSummary validates and canonicalizes the human operation summary.
func NormalizeSummary(raw string) (string, error) { return normalizeSummary(raw) }

func positiveRuleID(token string) bool {
	n, err := strconv.ParseUint(token, 10, 32)
	return err == nil && n > 0 && token[0] != '0'
}

func forbiddenPrefix(path []string) bool {
	if len(path) == 0 {
		return true
	}
	switch path[0] {
	case "system", "pki", "container":
		return true
	case "service":
		if len(path) > 1 && (path[1] == "ssh" || path[1] == "https") {
			return true
		}
	}
	return false
}

func allowedPath(path []string) bool {
	if len(path) == 0 || forbiddenPrefix(path) {
		return false
	}
	switch path[0] {
	case "firewall":
		if path[1] == "ipv4" || path[1] == "ipv6" {
			if len(path) == 5 && firewallChains[path[2]] && path[3] == "filter" && path[4] == "default-action" {
				return true
			}
			if len(path) >= 6 && firewallChains[path[2]] && path[3] == "filter" && path[4] == "rule" && positiveRuleID(path[5]) {
				return true
			}
		}
		if len(path) >= 3 && path[1] == "group" && firewallGroups[path[2]] {
			return true
		}
		return false
	case "nat":
		// Vantage exposes destination port forwarding only. Source/static NAT and
		// global NAT64 settings are intentionally outside the API write surface.
		return len(path) >= 4 && path[1] == "destination" && path[2] == "rule" && positiveRuleID(path[3])
	case "protocols":
		return len(path) >= 3 && path[1] == "static" && (path[2] == "route" || path[2] == "route6")
	case "interfaces":
		if path[1] == "pppoe" {
			// PPPoE has its own narrow allowlist; credentials are permitted only
			// as apply-time resolved Vault values for creating disabled sessions.
			if len(path) == 3 && pppoeWriteName(path[2]) {
				return true
			}
			if len(path) == 5 && pppoeWriteName(path[2]) && path[3] == "authentication" {
				return path[4] == "username" || path[4] == "password"
			}
			return len(path) == 4 && pppoeWriteName(path[2]) && (path[3] == "description" || path[3] == "mtu" || path[3] == "mru" || path[3] == "disable" || path[3] == "source-interface")
		}
		if len(path) == 4 && path[3] == "description" && interfaceTypes[path[1]] {
			return true
		}
		if len(path) >= 4 && path[1] == "wireguard" && path[3] == "peer" {
			return true
		}
		return interfaceWritePathAllowed(path)
	case "service":
		return len(path) >= 8 && path[1] == "dhcp-server" && path[2] == "shared-network-name" &&
			path[4] == "subnet" && path[6] == "static-mapping"
	}
	return false
}

// interfaceWritePathAllowed narrows the interface write surface to generated
// dummy/bridge nodes and the Ethernet enable/disable flag. Description writes
// for existing interfaces and WireGuard peer writes keep their own rules above.
func interfaceWritePathAllowed(path []string) bool {
	if len(path) < 3 {
		return false
	}
	name := path[2]
	switch path[1] {
	case "dummy":
		if !dummyWriteName.MatchString(name) {
			return false
		}
		if len(path) == 3 {
			return true
		}
		return len(path) == 4 && (path[3] == "address" || path[3] == "disable")
	case "bridge":
		if !bridgeWriteName.MatchString(name) {
			return false
		}
		if len(path) == 3 {
			return true
		}
		if len(path) == 4 {
			return path[3] == "address" || path[3] == "disable"
		}
		if len(path) == 5 && path[3] == "member" && path[4] == "interface" {
			return true
		}
		return len(path) == 6 && path[3] == "member" && path[4] == "interface" && ifaceWriteName.MatchString(path[5])
	case "ethernet":
		return ifaceWriteName.MatchString(name) && len(path) == 4 && path[3] == "disable"
	}
	return false
}

func validateInterfaceWrite(change Change) error {
	path := change.Path
	if len(path) == 4 && path[3] == "description" {
		if change.Action == ActionSet && utf8.RuneCountInString(change.Value) > 80 {
			return errors.New("interface description exceeds 80 characters")
		}
		return nil
	}
	typ, name := path[1], path[2]
	switch typ {
	case "dummy":
		if !dummyWriteName.MatchString(name) {
			return errors.New("invalid dummy interface name")
		}
	case "bridge":
		if !bridgeWriteName.MatchString(name) {
			return errors.New("invalid bridge interface name")
		}
	case "ethernet":
		if !ifaceWriteName.MatchString(name) {
			return errors.New("invalid ethernet interface name")
		}
		if len(path) != 4 || path[3] != "disable" {
			return errors.New("ethernet writes are limited to description and disable")
		}
		if change.Action == ActionSet && change.Value != "" {
			return errors.New("interface disable must be a valueless set flag")
		}
		return nil
	default:
		return errors.New("unsupported interface write")
	}
	if len(path) == 3 {
		if change.Action != ActionDelete {
			return errors.New("whole interface creation must use explicit leaves; only deletion is allowed")
		}
		return nil
	}
	if len(path) == 4 {
		switch path[3] {
		case "disable":
			if change.Action == ActionSet && change.Value != "" {
				return errors.New("interface disable must be a valueless set flag")
			}
			return nil
		case "address":
			return validateInterfaceAddressChange(change)
		}
		return errors.New("unsupported interface leaf write")
	}
	if typ == "bridge" {
		if len(path) == 5 && path[3] == "member" && path[4] == "interface" {
			if change.Action != ActionSet || !ifaceWriteName.MatchString(change.Value) {
				return errors.New("bridge member add must be a set with a valid interface name")
			}
			return nil
		}
		if len(path) == 6 && path[3] == "member" && path[4] == "interface" {
			if change.Action != ActionDelete || !ifaceWriteName.MatchString(path[5]) {
				return errors.New("bridge member delete must name a valid interface")
			}
			return nil
		}
	}
	return errors.New("unsupported interface write leaf")
}

func validateInterfaceAddressChange(change Change) error {
	if change.Action == ActionDelete {
		return nil
	}
	value := change.Value
	if value == "" || strings.TrimSpace(value) != value || strings.Contains(value, "%") || strings.Count(value, "/") != 1 {
		return errors.New("interface address must be an IPv4 CIDR value")
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil || !prefix.Addr().Is4() || prefix.Addr().Is4In6() {
		return errors.New("interface address must be an IPv4 CIDR value")
	}
	if bits := prefix.Bits(); bits < 1 || bits > 32 {
		return errors.New("interface address prefix must be between 1 and 32")
	}
	return nil
}

func pppoeWriteName(name string) bool {
	if len(name) < 6 || len(name) > 9 || !strings.HasPrefix(name, "pppoe") {
		return false
	}
	for _, ch := range name[5:] {
		if ch < '0' || ch > '9' {
			return false
		}
	}
	return true
}

// validatePPPoeWrite restricts the only PPPoE write leaves to metadata/lifecycle
// values that cannot read, rewrite or carry credentials.
func validatePPPoeWrite(change Change) error {
	if len(change.Path) == 3 {
		if change.Action != ActionDelete || change.Value != "" {
			return errors.New("whole pppoe session deletion must be a valueless delete")
		}
		return nil
	}
	if len(change.Path) == 5 {
		if change.Action != ActionSet {
			return errors.New("pppoe authentication only supports resolved set values")
		}
		value := change.Value
		if value == "" || utf8.RuneCountInString(value) > 256 {
			return errors.New("pppoe authentication value must be non-empty and at most 256 characters")
		}
		return nil
	}
	leaf := change.Path[3]
	switch leaf {
	case "source-interface":
		if change.Action != ActionSet || change.Value == "" || len(change.Value) > 64 {
			return errors.New("pppoe source-interface must be a non-empty set value")
		}
		first := change.Value[0]
		if !((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z')) {
			return errors.New("pppoe source-interface must start with a letter")
		}
		for _, ch := range change.Value {
			if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.') {
				return errors.New("pppoe source-interface contains unsupported characters")
			}
		}
	case "mru":
		if change.Action == ActionSet {
			if change.Value == "" {
				return errors.New("pppoe mru must be an integer between 576 and 9000")
			}
			for _, ch := range change.Value {
				if ch < '0' || ch > '9' {
					return errors.New("pppoe mru must be an integer between 576 and 9000")
				}
			}
			value, err := strconv.Atoi(change.Value)
			if err != nil || value < 576 || value > 9000 {
				return errors.New("pppoe mru must be an integer between 576 and 9000")
			}
		}
	case "disable":
		if change.Action == ActionSet && change.Value != "" {
			return errors.New("pppoe disable must be a valueless set flag")
		}
	case "description":
		if change.Action == ActionSet {
			if strings.TrimSpace(change.Value) == "" {
				return errors.New("pppoe description must not be empty")
			}
			if utf8.RuneCountInString(change.Value) > 60 {
				return errors.New("pppoe description exceeds 60 characters")
			}
		}
	case "mtu":
		if change.Action == ActionSet {
			if change.Value == "" {
				return errors.New("pppoe mtu must be an integer between 576 and 9000")
			}
			for _, ch := range change.Value {
				if ch < '0' || ch > '9' {
					return errors.New("pppoe mtu must be an integer between 576 and 9000")
				}
			}
			value, err := strconv.Atoi(change.Value)
			if err != nil || value < 576 || value > 9000 {
				return errors.New("pppoe mtu must be an integer between 576 and 9000")
			}
		}
	default:
		return errors.New("unsupported pppoe write leaf")
	}
	return nil
}

func validatePath(path []string) error {
	if len(path) == 0 || len(path) > MaxPathTokens {
		return fmt.Errorf("path must contain 1..%d tokens", MaxPathTokens)
	}
	for _, token := range path {
		if token == "" || len(token) > MaxPathTokenBytes {
			return errors.New("path token is empty or too long")
		}
		if strings.Contains(token, "..") || strings.ContainsAny(token, "\\\x00") {
			return errors.New("path traversal or separator is not allowed")
		}
		if !pathTokenPattern.MatchString(token) {
			return fmt.Errorf("path token contains unsupported characters: %q", token)
		}
	}
	return nil
}

// ValidateChanges enforces both the syntax and the API write allowlist. It is
// deliberately called inside the guard engine, not only at the socket edge.
func ValidateChanges(changes []Change) error {
	if len(changes) == 0 {
		return errors.New("at least one change is required")
	}
	if len(changes) > MaxChanges {
		return fmt.Errorf("too many changes (maximum %d)", MaxChanges)
	}
	total := 0
	for i, change := range changes {
		if err := validatePath(change.Path); err != nil {
			return fmt.Errorf("change %d: %w", i+1, err)
		}
		if forbiddenPrefix(change.Path) {
			return fmt.Errorf("change %d: protected configuration namespace %q is not writable", i+1, strings.Join(change.Path[:min(2, len(change.Path))], " "))
		}
		if !allowedPath(change.Path) {
			return fmt.Errorf("change %d: path is outside the API allowlist", i+1)
		}
		if change.Path[0] == "interfaces" {
			switch {
			case change.Path[1] == "pppoe":
				if err := validatePPPoeWrite(change); err != nil {
					return fmt.Errorf("change %d: %w", i+1, err)
				}
			case change.Path[1] == "wireguard" && len(change.Path) >= 4 && change.Path[3] == "peer":
				// Legacy WireGuard peer writes stay on their existing narrow path rule.
			default:
				if err := validateInterfaceWrite(change); err != nil {
					return fmt.Errorf("change %d: %w", i+1, err)
				}
			}
		}
		switch change.Action {
		case ActionSet:
			// An omitted/empty value is a valueless VyOS flag such as `log` or
			// `disable`, rendered as `set <path>` without a trailing token.
			if len(change.Value) > MaxValueBytes {
				return fmt.Errorf("change %d: value exceeds %d bytes", i+1, MaxValueBytes)
			}
			if !utf8.ValidString(change.Value) {
				return fmt.Errorf("change %d: value is not valid UTF-8", i+1)
			}
			for _, r := range change.Value {
				if r == '\n' || r == '\r' || r == 0 || r == 0x7f || (r < 0x20 && r != '\t') {
					return fmt.Errorf("change %d: value contains control characters", i+1)
				}
			}
			// Tabs are never needed by the supported schema and complicate line-oriented logs.
			if strings.ContainsRune(change.Value, '\t') {
				return fmt.Errorf("change %d: value contains a tab character", i+1)
			}
			total += len(change.Value)
		case ActionDelete:
			if change.Value != "" {
				return fmt.Errorf("change %d: delete must not carry a value", i+1)
			}
		default:
			return fmt.Errorf("change %d: action must be set or delete", i+1)
		}
		for _, token := range change.Path {
			total += len(token)
		}
	}
	if total > MaxTotalChangeBytes {
		return errors.New("change set is too large")
	}
	return nil
}
