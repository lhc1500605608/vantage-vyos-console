package router

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"unicode/utf8"
)

// configContainers lists container nodes that VyOS leaves behind (empty) after
// deleting their last child. Only these are pruned before fingerprinting.
var configContainers = map[string]bool{
	"firewall": true, "ipv4": true, "forward": true, "input": true, "output": true, "filter": true, "rule": true,
	"group": true, "address-group": true, "network-group": true, "port-group": true, "mac-group": true,
	"nat": true, "destination": true, "source": true, "protocols": true, "static": true, "route": true,
	"interfaces": true, "ethernet": true, "wireguard": true, "peer": true, "bridge": true, "pppoe": true,
	"service": true, "dhcp-server": true, "shared-network-name": true, "subnet": true, "static-mapping": true,
}

func normalizeConfigForFingerprint(value any) any {
	switch v := value.(type) {
	case []any:
		out := make([]any, len(v))
		for i, child := range v {
			out[i] = normalizeConfigForFingerprint(child)
		}
		return out
	case map[string]any:
		normalized := make(map[string]any, len(v))
		for key, child := range v {
			n := normalizeConfigForFingerprint(child)
			if configContainers[key] {
				if obj, ok := n.(map[string]any); ok && len(obj) == 0 {
					continue
				}
			}
			normalized[key] = n
		}
		return normalized
	default:
		return value
	}
}

func writeCanonicalJSON(buf *bytes.Buffer, value any) error {
	switch v := value.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if v {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		writeJSONString(buf, v)
	case json.Number:
		buf.WriteString(v.String())
	case float64:
		buf.WriteString(strconv.FormatFloat(v, 'f', -1, 64))
	case int:
		buf.WriteString(strconv.Itoa(v))
	case int64:
		buf.WriteString(strconv.FormatInt(v, 10))
	case []any:
		buf.WriteByte('[')
		for i, child := range v {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalJSON(buf, child); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, key := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJSONString(buf, key)
			buf.WriteByte(':')
			if err := writeCanonicalJSON(buf, v[key]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("unsupported configuration value type %T", value)
	}
	return nil
}

// writeJSONString matches JSON.stringify for strings (no HTML escaping).
func writeJSONString(buf *bytes.Buffer, s string) {
	const hexDigits = "0123456789abcdef"
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 {
				buf.WriteString(`\u00`)
				buf.WriteByte(hexDigits[(r>>4)&0xf])
				buf.WriteByte(hexDigits[r&0xf])
			} else if r == utf8.RuneError {
				buf.WriteRune(r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

// ConfigFingerprint computes the SHA-256 over the canonical JSON of the running
// configuration with empty container nodes pruned. It matches Node's
// configFingerprint so fingerprints stored by the Node backend stay comparable.
func ConfigFingerprint(config map[string]any) (string, error) {
	var buf bytes.Buffer
	normalized := normalizeConfigForFingerprint(map[string]any(config))
	if err := writeCanonicalJSON(&buf, normalized); err != nil {
		return "", err
	}
	sum := sha256.Sum256(buf.Bytes())
	return hex.EncodeToString(sum[:]), nil
}

var vyosVersionPattern = regexp.MustCompile(`(?:^|[^0-9])(\d{1,4})\.\d+`)

// DHCPMacLeafFor picks the static-mapping MAC leaf for a VyOS version:
// VyOS 2026.x uses `mac`, older releases used `mac-address`.
func DHCPMacLeafFor(version string) string {
	m := vyosVersionPattern.FindStringSubmatch(version)
	if m == nil {
		return "mac"
	}
	major, err := strconv.Atoi(m[1])
	if err != nil {
		return "mac"
	}
	if major < 2026 {
		return "mac-address"
	}
	return "mac"
}
