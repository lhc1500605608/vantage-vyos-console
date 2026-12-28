package vyos

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf8"
)

// Mirrors server/routers/live.ts CONFIG_CONTAINERS: VyOS leaves empty container
// nodes after deleting their last child, so only those nodes are pruned.
var configContainers = map[string]bool{
	"firewall": true, "ipv4": true, "forward": true, "input": true, "output": true, "filter": true, "rule": true,
	"group": true, "address-group": true, "network-group": true, "port-group": true, "mac-group": true,
	"nat": true, "destination": true, "source": true, "protocols": true, "static": true, "route": true,
	"interfaces": true, "ethernet": true, "wireguard": true, "peer": true, "bridge": true, "pppoe": true,
	"service": true, "dhcp-server": true, "shared-network-name": true, "subnet": true, "static-mapping": true,
}

// FingerprintJSON computes SHA-256 over the same canonical form used by the
// existing Node backend's configFingerprint function.
func FingerprintJSON(raw []byte) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return "", fmt.Errorf("parse running configuration JSON: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return "", errors.New("running configuration JSON has trailing data")
	}
	root, ok := value.(map[string]any)
	if !ok {
		return "", errors.New("running configuration JSON root is not an object")
	}
	_ = root
	var out bytes.Buffer
	if err := writeCanonical(&out, normalizeValue(value)); err != nil {
		return "", err
	}
	sum := sha256.Sum256(out.Bytes())
	return hex.EncodeToString(sum[:]), nil
}

func normalizeValue(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, child := range v {
			normalized := normalizeValue(child)
			if configContainers[key] {
				if obj, ok := normalized.(map[string]any); ok && len(obj) == 0 {
					continue
				}
			}
			out[key] = normalized
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, child := range v {
			out[i] = normalizeValue(child)
		}
		return out
	default:
		return value
	}
}

func writeCanonical(buf *bytes.Buffer, value any) error {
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
	case []any:
		buf.WriteByte('[')
		for i, child := range v {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, child); err != nil {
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
			if err := writeCanonical(buf, v[key]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("unexpected configuration JSON value %T", value)
	}
	return nil
}

// writeJSONString matches JSON.stringify for strings (notably it does not
// escape '<', '>' or '&' the way Go's default JSON encoder does).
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

// RedactCommandLine hides values of sensitive leaves in admin-facing diffs.
func RedactCommandLine(line string) string {
	lower := strings.ToLower(line)
	sensitive := []string{"password", "passwd", "secret", "private-key", "preshared-key", "pre-shared-key", "psk", "api", "key", "token", "community", "authentication"}
	for _, word := range sensitive {
		if strings.Contains(lower, word) {
			tokens := strings.Fields(line)
			if len(tokens) < 2 {
				return "<redacted configuration line>"
			}
			return strings.Join(tokens[:len(tokens)-1], " ") + " '<redacted>'"
		}
	}
	return line
}
