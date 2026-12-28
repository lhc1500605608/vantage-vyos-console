//go:build linux

package rescue

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func fixedExecutable(candidates ...string) string {
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return candidate
		}
	}
	return ""
}

func runFixed(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	path := fixedExecutable("/usr/bin/"+name, "/bin/"+name, "/usr/sbin/"+name, "/sbin/"+name)
	if path == "" {
		return "", fmt.Errorf("%s is not installed", name)
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, path, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	var out bytes.Buffer
	cmd.Stdout = &limitedWriter{buf: &out, limit: 128 << 10}
	cmd.Stderr = &limitedWriter{buf: &out, limit: 128 << 10}
	if err := cmd.Run(); err != nil {
		if runCtx.Err() == context.DeadlineExceeded {
			return out.String(), fmt.Errorf("%s timed out", name)
		}
		return out.String(), err
	}
	return out.String(), nil
}

type limitedWriter struct {
	buf   *bytes.Buffer
	limit int
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	if w.buf.Len() < w.limit {
		remaining := w.limit - w.buf.Len()
		if len(p) > remaining {
			p = p[:remaining]
		}
		_, _ = w.buf.Write(p)
	}
	return len(p), nil
}

func asciiLines(raw string, max int) []string {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	out := []string{}
	for _, line := range strings.Split(raw, "\n") {
		var b strings.Builder
		for _, r := range line {
			if r == '\t' {
				b.WriteByte(' ')
			} else if r >= 0x20 && r <= 0x7e {
				b.WriteRune(r)
			} else if r == '\n' {
				b.WriteByte('\n')
			} else {
				b.WriteByte('?')
			}
		}
		text := strings.TrimRight(b.String(), " ")
		if text != "" {
			out = append(out, text)
		}
		if len(out) >= max {
			break
		}
	}
	return out
}

func pingFallback(ctx context.Context, host string, count int, timeout time.Duration, primary error) DiagResult {
	path := fixedExecutable("/usr/bin/ping", "/bin/ping", "/usr/sbin/ping", "/sbin/ping")
	if path == "" {
		return DiagResult{Lines: []string{fmt.Sprintf("PING %s: FAILED (%s)", host, primary.Error())}}
	}
	waitSeconds := int(timeout.Seconds() + 0.999)
	if waitSeconds < 1 {
		waitSeconds = 1
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout*time.Duration(count+1)+2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, path, "-n", "-c", strconv.Itoa(count), "-W", strconv.Itoa(waitSeconds), host)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	output, err := cmd.CombinedOutput()
	lines := asciiLines(string(output), 24)
	if len(lines) == 0 {
		lines = []string{fmt.Sprintf("PING %s: FAILED (%v; native probe: %v)", host, err, primary)}
	}
	ok := err == nil
	return DiagResult{OK: ok, Lines: lines}
}

func Traceroute(ctx context.Context, rawHost string, maxHops int) DiagResult {
	host, err := NormalizeTarget(rawHost)
	if err != nil {
		return DiagResult{Lines: []string{"ERROR: " + err.Error()}}
	}
	if maxHops < 1 || maxHops > 16 {
		maxHops = 12
	}
	path := fixedExecutable("/usr/bin/traceroute", "/bin/traceroute", "/usr/sbin/traceroute", "/sbin/traceroute")
	if path == "" {
		return DiagResult{Lines: []string{"TRACEROUTE: system traceroute binary is not installed"}}
	}
	runCtx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, path, "-n", "-q", "1", "-w", "1", "-m", strconv.Itoa(maxHops), host)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	output, runErr := cmd.CombinedOutput()
	lines := asciiLines(string(output), 24)
	if len(lines) == 0 {
		if runErr != nil {
			lines = []string{"TRACEROUTE: " + runErr.Error()}
		} else {
			lines = []string{"TRACEROUTE: no output"}
		}
	}
	return DiagResult{OK: runErr == nil, Lines: lines}
}

func Routes() DiagResult {
	lines := []string{"IPv4 routing table (kernel):"}
	v4, v4err := os.ReadFile("/proc/net/route")
	if v4err != nil {
		lines = append(lines, "  IPv4 routes unavailable: "+v4err.Error())
	} else {
		parsed := parseProcRoutesV4(v4)
		if len(parsed) == 0 {
			lines = append(lines, "  (no IPv4 routes)")
		}
		for _, line := range parsed {
			lines = append(lines, "  "+line)
		}
	}
	lines = append(lines, "IPv6 routing table (kernel):")
	v6, v6err := os.ReadFile("/proc/net/ipv6_route")
	if v6err != nil {
		lines = append(lines, "  IPv6 routes unavailable: "+v6err.Error())
	} else {
		parsed := parseProcRoutesV6(v6)
		if len(parsed) == 0 {
			lines = append(lines, "  (no IPv6 routes)")
		}
		for _, line := range parsed {
			lines = append(lines, "  "+line)
		}
	}
	if len(lines) > 60 {
		lines = append(lines[:60], "  ... output truncated ...")
	}
	return DiagResult{OK: v4err == nil || v6err == nil, Lines: lines}
}

func decodeLittleEndianIPv4(hexText string) (string, bool) {
	if len(hexText) != 8 {
		return "", false
	}
	n, err := strconv.ParseUint(hexText, 16, 32)
	if err != nil {
		return "", false
	}
	return fmt.Sprintf("%d.%d.%d.%d", n&0xff, (n>>8)&0xff, (n>>16)&0xff, (n>>24)&0xff), true
}

func parseProcRoutesV4(raw []byte) []string {
	out := []string{}
	for i, line := range strings.Split(string(raw), "\n") {
		if i == 0 || strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		dst, ok1 := decodeLittleEndianIPv4(fields[1])
		gateway, ok2 := decodeLittleEndianIPv4(fields[2])
		mask, ok3 := decodeLittleEndianIPv4(fields[7])
		if !ok1 || !ok2 || !ok3 {
			continue
		}
		maskIP := strings.Split(mask, ".")
		ones := 0
		for _, octet := range maskIP {
			n, _ := strconv.Atoi(octet)
			for bit := 7; bit >= 0; bit-- {
				if n&(1<<bit) != 0 {
					ones++
				}
			}
		}
		prefix := dst
		if mask == "0.0.0.0" {
			prefix = "default"
		} else {
			prefix = fmt.Sprintf("%s/%d", dst, ones)
		}
		line := fmt.Sprintf("%-18s", prefix)
		if gateway != "0.0.0.0" {
			line += " via " + gateway
		}
		line += " dev " + fields[0] + " metric " + fields[6]
		out = append(out, line)
	}
	return out
}

func parseProcRoutesV6(raw []byte) []string {
	out := []string{}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		destHex, prefixHex, nextHopHex := fields[0], fields[1], fields[4]
		if len(destHex) != 32 || len(nextHopHex) != 32 {
			continue
		}
		destBytes := make([]byte, 16)
		hopBytes := make([]byte, 16)
		ok := true
		for i := 0; i < 16; i++ {
			d, err1 := strconv.ParseUint(destHex[i*2:i*2+2], 16, 8)
			h, err2 := strconv.ParseUint(nextHopHex[i*2:i*2+2], 16, 8)
			if err1 != nil || err2 != nil {
				ok = false
				break
			}
			destBytes[i] = byte(d)
			hopBytes[i] = byte(h)
		}
		if !ok {
			continue
		}
		prefixNum, err := strconv.ParseUint(prefixHex, 16, 8)
		if err != nil || prefixNum > 128 {
			continue
		}
		var prefix string
		if prefixNum == 0 {
			prefix = "default"
		} else {
			prefix = fmt.Sprintf("%s/%d", netIPString(destBytes), prefixNum)
		}
		line := fmt.Sprintf("%-42s", prefix)
		hop := netIPString(hopBytes)
		if hop != "::" {
			line += " via " + hop
		}
		line += " dev " + fields[9] + " metric " + fields[5]
		out = append(out, line)
	}
	return out
}

func netIPString(raw []byte) string {
	// Avoid importing net here solely for formatting procfs fixed-width words.
	if len(raw) == 4 {
		return fmt.Sprintf("%d.%d.%d.%d", raw[0], raw[1], raw[2], raw[3])
	}
	if len(raw) == 16 {
		groups := make([]string, 8)
		for i := 0; i < 8; i++ {
			groups[i] = fmt.Sprintf("%02x%02x", raw[i*2], raw[i*2+1])
		}
		return strings.Join(groups, ":")
	}
	return ""
}

func Listening() DiagResult {
	lines := []string{"Local listening sockets (TCP and UDP):"}
	count := 0
	for _, proto := range []struct {
		name  string
		state string
	}{{"tcp", "0A"}, {"tcp6", "0A"}, {"udp", "07"}, {"udp6", "07"}} {
		raw, err := os.ReadFile(filepath.Join("/proc/net", proto.name))
		if err != nil {
			continue
		}
		seen := map[string]bool{}
		for i, line := range strings.Split(string(raw), "\n") {
			if i == 0 || strings.TrimSpace(line) == "" {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 4 || fields[3] != proto.state {
				continue
			}
			address, port, ok := decodeProcAddress(fields[1], proto.name)
			if !ok || seen[address+":"+port] {
				continue
			}
			seen[address+":"+port] = true
			lines = append(lines, fmt.Sprintf("  %-4s %-39s port %s", strings.ToUpper(strings.TrimRight(proto.name, "6")), address, port))
			count++
			if count >= 48 {
				lines = append(lines, "  ... output truncated ...")
				return DiagResult{OK: true, Lines: lines}
			}
		}
	}
	if count == 0 {
		lines = append(lines, "  (no listening sockets found)")
	}
	return DiagResult{OK: count > 0, Lines: lines}
}

func decodeProcAddress(token, proto string) (string, string, bool) {
	colon := strings.LastIndexByte(token, ':')
	if colon < 1 {
		return "", "", false
	}
	raw, err := strconv.ParseUint(token[colon+1:], 16, 16)
	if err != nil {
		return "", "", false
	}
	port := strconv.FormatUint(raw, 10)
	addrHex := token[:colon]
	if strings.HasSuffix(proto, "6") {
		if len(addrHex) != 32 {
			return "", "", false
		}
		buf := make([]byte, 16)
		for word := 0; word < 4; word++ {
			for j := 0; j < 4; j++ {
				pair := addrHex[word*8+j*2 : word*8+j*2+2]
				v, err := strconv.ParseUint(pair, 16, 8)
				if err != nil {
					return "", "", false
				}
				buf[word*4+3-j] = byte(v)
			}
		}
		return netIPString(buf), port, true
	}
	if len(addrHex) != 8 {
		return "", "", false
	}
	// IPv4 sockets in /proc/net/tcp are a single little-endian 32-bit word.
	buf, err := hex.DecodeString(addrHex)
	if err != nil || len(buf) != 4 {
		return "", "", false
	}
	buf[0], buf[1], buf[2], buf[3] = buf[3], buf[2], buf[1], buf[0]
	return netIPString(buf), port, true
}

var errRescueUnsupported = errors.New("rescue operation is not supported on this platform")
