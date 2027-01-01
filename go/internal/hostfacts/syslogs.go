package hostfacts

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// SystemLogQuery selects a bounded, allowlisted slice of system journal logs.
type SystemLogQuery struct {
	Source string `json:"source,omitempty"` // all | vantage-api | vantage-guardd | vyos | dhcp | kernel
	Level  string `json:"level,omitempty"`  // all | error | warning | info
	Query  string `json:"query,omitempty"`  // case-insensitive substring filter
	Limit  int    `json:"limit,omitempty"`  // 20..500, default 150
}

// SystemLogEntry is one normalized journald log line.
type SystemLogEntry struct {
	Timestamp int64  `json:"ts"`
	Unit      string `json:"unit"`
	Level     string `json:"level"`
	PID       string `json:"pid,omitempty"`
	Message   string `json:"message"`
}

// SystemLogResult is the response payload for read-only system log queries.
type SystemLogResult struct {
	Available   bool             `json:"available"`
	Source      string           `json:"source"`
	CollectedAt int64            `json:"collectedAt"`
	Items       []SystemLogEntry `json:"items"`
	Error       string           `json:"error,omitempty"`
}

var (
	logRedactBearer = regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}`)
	logRedactVntKey = regexp.MustCompile(`vnt_[A-Za-z0-9_-]{8,}`)
	logRedactKV     = regexp.MustCompile(`(?i)((?:password|passwd|secret|api[_-]?key|token)\s*[=:]\s*)[^\s"',;}{]+`)
)

func redactLogMessage(msg string) string {
	msg = logRedactBearer.ReplaceAllString(msg, "${1}<redacted>")
	msg = logRedactVntKey.ReplaceAllString(msg, "vnt_<redacted>")
	msg = logRedactKV.ReplaceAllString(msg, "${1}<redacted>")
	if len(msg) > 2000 {
		msg = msg[:2000] + "…"
	}
	return msg
}

func normalizeLogSource(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "vantage-api", "vantage-guardd", "vyos", "dhcp", "kernel":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "all"
	}
}

func normalizeLogLevel(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "error", "warning", "info":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "all"
	}
}

func priorityToLevel(raw string) string {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return "info"
	}
	switch {
	case n <= 3:
		return "error"
	case n == 4:
		return "warning"
	case n <= 6:
		return "info"
	default:
		return "debug"
	}
}

// ReadSystemLogs collects bounded, redacted systemd journal logs using a strict
// non-shell allowlist of units and priorities.
func ReadSystemLogs(ctx context.Context, q SystemLogQuery) SystemLogResult {
	src := normalizeLogSource(q.Source)
	lvl := normalizeLogLevel(q.Level)
	limit := q.Limit
	if limit <= 0 {
		limit = 150
	}
	if limit < 20 {
		limit = 20
	}
	if limit > 500 {
		limit = 500
	}
	needle := strings.ToLower(strings.TrimSpace(q.Query))
	if len(needle) > 120 {
		needle = needle[:120]
	}

	res := SystemLogResult{
		Source:      src,
		CollectedAt: time.Now().UnixMilli(),
		Items:       []SystemLogEntry{},
	}

	jbin, err := exec.LookPath("journalctl")
	if err != nil {
		res.Error = "当前环境未安装 journalctl，无法读取系统日志。"
		return res
	}

	// Fetch a slightly larger window when filtering by substring so matching
	// lines still fill up to `limit`.
	fetchN := limit
	if needle != "" && fetchN < 500 {
		fetchN = 500
	}

	args := []string{"--no-pager", "--output=json", "--reverse", "-n", strconv.Itoa(fetchN)}
	switch src {
	case "vantage-api":
		args = append(args, "-u", "vantage-api.service")
	case "vantage-guardd":
		args = append(args, "-u", "vantage-guardd.service")
	case "vyos":
		args = append(args, "-u", "vyos-router.service", "-u", "vyos-configd.service", "-u", "vyos-http-api.service")
	case "dhcp":
		args = append(args, "-u", "kea-dhcp4-server.service", "-u", "isc-dhcp-server.service")
	case "kernel":
		args = append(args, "-k")
	}

	switch lvl {
	case "error":
		args = append(args, "-p", "0..3")
	case "warning":
		args = append(args, "-p", "0..4")
	case "info":
		args = append(args, "-p", "0..6")
	}

	runCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, jbin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg == "" {
			errMsg = err.Error()
		}
		res.Error = "读取系统日志失败：" + errMsg
		return res
	}

	res.Available = true
	scanner := bufio.NewScanner(&stdout)
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var raw map[string]any
		if err := json.Unmarshal(line, &raw); err != nil {
			continue
		}
		msg := journalString(raw["MESSAGE"])
		if msg == "" {
			continue
		}
		unit := journalString(raw["SYSLOG_IDENTIFIER"])
		if unit == "" {
			unit = strings.TrimSuffix(journalString(raw["_SYSTEMD_UNIT"]), ".service")
		}
		if unit == "" {
			unit = "system"
		}
		if needle != "" &&
			!strings.Contains(strings.ToLower(msg), needle) &&
			!strings.Contains(strings.ToLower(unit), needle) {
			continue
		}
		var tsMs int64
		if us, err := strconv.ParseInt(journalString(raw["__REALTIME_TIMESTAMP"]), 10, 64); err == nil && us > 0 {
			tsMs = us / 1000
		}
		res.Items = append(res.Items, SystemLogEntry{
			Timestamp: tsMs,
			Unit:      unit,
			Level:     priorityToLevel(journalString(raw["PRIORITY"])),
			PID:       journalString(raw["_PID"]),
			Message:   redactLogMessage(msg),
		})
		if len(res.Items) >= limit {
			break
		}
	}
	return res
}

func journalString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		// journalctl encodes non-UTF8 MESSAGE as a JSON byte array
		b := make([]byte, 0, len(t))
		for _, item := range t {
			if f, ok := item.(float64); ok && f >= 0 && f <= 255 {
				b = append(b, byte(f))
			}
		}
		return string(b)
	default:
		return ""
	}
}
