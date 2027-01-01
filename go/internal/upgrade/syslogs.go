package upgrade

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"vantage/internal/hostfacts"
	"vantage/internal/httpapi"
	"vantage/internal/ipc"
)

func (m *Module) handleSystemLogs(w http.ResponseWriter, r *http.Request) {
	q := hostfacts.SystemLogQuery{
		Source: r.URL.Query().Get("source"),
		Level:  r.URL.Query().Get("level"),
		Query:  r.URL.Query().Get("q"),
	}
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		if n, err := strconv.Atoi(rawLimit); err == nil {
			q.Limit = n
		}
	}

	if m.srv.Config.Mode == "demo" {
		httpapi.WriteJSON(w, http.StatusOK, demoSystemLogs(q))
		return
	}

	if m.guardSocket != "" {
		if res, ok := m.fetchGuardSystemLogs(r.Context(), q); ok {
			httpapi.WriteJSON(w, http.StatusOK, res)
			return
		}
	}

	// Fallback to local journalctl when guardd socket is unavailable (e.g., standalone).
	res := hostfacts.ReadSystemLogs(r.Context(), q)
	httpapi.WriteJSON(w, http.StatusOK, res)
}

func (m *Module) fetchGuardSystemLogs(ctx context.Context, q hostfacts.SystemLogQuery) (hostfacts.SystemLogResult, bool) {
	callCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	dialer := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(callCtx, "unix", m.guardSocket)
	if err != nil {
		return hostfacts.SystemLogResult{}, false
	}
	defer conn.Close()
	if dl, ok := callCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	wire, err := json.Marshal(ipc.Request{
		Op:         "system-logs",
		SystemLogs: &q,
	})
	if err != nil {
		return hostfacts.SystemLogResult{}, false
	}
	if _, err := conn.Write(append(wire, '\n')); err != nil {
		return hostfacts.SystemLogResult{}, false
	}
	line, err := bufio.NewReader(io.LimitReader(conn, ipc.MaxLineBytes)).ReadBytes('\n')
	if err != nil {
		return hostfacts.SystemLogResult{}, false
	}
	var resp ipc.Response
	if err := json.Unmarshal(line, &resp); err != nil || !resp.OK || resp.SystemLogs == nil {
		return hostfacts.SystemLogResult{}, false
	}
	return *resp.SystemLogs, true
}

func demoSystemLogs(q hostfacts.SystemLogQuery) hostfacts.SystemLogResult {
	now := time.Now().UnixMilli()
	all := []hostfacts.SystemLogEntry{
		{Timestamp: now - 15_000, Unit: "vantage-api", Level: "info", PID: "1024", Message: "HTTP GET /api/overview 200 OK (11ms)"},
		{Timestamp: now - 48_000, Unit: "vantage-guardd", Level: "info", PID: "812", Message: "event=watchdog_probe state=IDLE link=up ips=ok ports=ok"},
		{Timestamp: now - 125_000, Unit: "kernel", Level: "warning", PID: "0", Message: "[ipv4-INP-default-D] IN=eth0 OUT= SRC=198.51.100.42 DST=10.233.0.1 PROTO=TCP SPT=51422 DPT=22 SYN"},
		{Timestamp: now - 240_000, Unit: "vyos-configd", Level: "info", PID: "640", Message: "Configuration commit succeeded (session 41102)"},
		{Timestamp: now - 420_000, Unit: "kea-dhcp4-server", Level: "info", PID: "918", Message: "DHCPACK on 10.233.0.153 to aa:bb:cc:dd:ee:01 via br0"},
		{Timestamp: now - 900_000, Unit: "vantage-api", Level: "warning", PID: "1024", Message: "webhook delivery retry scheduled for channel pushplus (attempt 1)"},
	}
	src := strings.ToLower(strings.TrimSpace(q.Source))
	lvl := strings.ToLower(strings.TrimSpace(q.Level))
	needle := strings.ToLower(strings.TrimSpace(q.Query))
	out := make([]hostfacts.SystemLogEntry, 0, len(all))
	for _, item := range all {
		if src != "" && src != "all" {
			switch src {
			case "vantage-api":
				if item.Unit != "vantage-api" {
					continue
				}
			case "vantage-guardd":
				if item.Unit != "vantage-guardd" {
					continue
				}
			case "vyos":
				if !strings.HasPrefix(item.Unit, "vyos") {
					continue
				}
			case "dhcp":
				if !strings.Contains(item.Unit, "dhcp") {
					continue
				}
			case "kernel":
				if item.Unit != "kernel" {
					continue
				}
			}
		}
		if lvl == "error" && item.Level != "error" {
			continue
		}
		if lvl == "warning" && item.Level != "error" && item.Level != "warning" {
			continue
		}
		if needle != "" && !strings.Contains(strings.ToLower(item.Message), needle) && !strings.Contains(strings.ToLower(item.Unit), needle) {
			continue
		}
		out = append(out, item)
	}
	return hostfacts.SystemLogResult{
		Available:   true,
		Source:      src,
		CollectedAt: now,
		Items:       out,
	}
}
