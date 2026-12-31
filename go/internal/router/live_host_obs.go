package router

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"vantage/internal/changes"
	"vantage/internal/hostfacts"
)

const securityResolvedKVKey = "security.resolved_events"

// PrivilegedObsProvider fetches read-only privileged host observations
// (conntrack, kernel firewall logs, multi-source DHCP leases). *SocketGuardClient
// implements this over guardd's restricted API socket.
type PrivilegedObsProvider interface {
	HostObs(ctx context.Context) (*hostfacts.PrivilegedSnapshot, error)
}

type localPrivilegedFacts interface {
	PrivilegedSnapshot(ctx context.Context) hostfacts.PrivilegedSnapshot
}

// ConntrackData is the response shape of GET /api/audit/conntrack.
type ConntrackData struct {
	Mode        string                     `json:"mode"`
	Available   bool                       `json:"available"`
	Source      string                     `json:"source,omitempty"`
	Count       *int64                     `json:"count,omitempty"`
	Max         *int64                     `json:"max,omitempty"`
	Truncated   bool                       `json:"truncated,omitempty"`
	CollectedAt int64                      `json:"collectedAt"`
	Items       []hostfacts.ConntrackEntry `json:"items"`
	Errors      []string                   `json:"errors,omitempty"`
}

func (s *LiveService) privilegedObs(ctx context.Context) (*hostfacts.PrivilegedSnapshot, bool) {
	if s == nil {
		return nil, false
	}
	s.privObsMu.Lock()
	if s.privObsCache != nil && s.now().Sub(s.privObsAt) < 3*time.Second {
		cp := *s.privObsCache
		s.privObsMu.Unlock()
		return &cp, true
	}
	s.privObsMu.Unlock()

	var snap *hostfacts.PrivilegedSnapshot
	if s.guardObs != nil {
		obsCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		got, err := s.guardObs.HostObs(obsCtx)
		cancel()
		if err == nil && got != nil {
			snap = got
		}
	}
	if snap == nil && s.obs != nil && s.obs.facts != nil {
		if local, ok := s.obs.facts.(localPrivilegedFacts); ok {
			obsCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
			got := local.PrivilegedSnapshot(obsCtx)
			cancel()
			snap = &got
		}
	}
	if snap == nil {
		return nil, false
	}
	s.privObsMu.Lock()
	cp := *snap
	s.privObsCache = &cp
	s.privObsAt = s.now()
	s.privObsMu.Unlock()
	return snap, true
}

// Conntrack implements GET /api/audit/conntrack in live mode.
func (s *LiveService) Conntrack(ctx context.Context) (*ConntrackData, error) {
	resp := &ConntrackData{
		Mode:        changes.ModeLive,
		CollectedAt: s.nowMs(),
		Items:       []hostfacts.ConntrackEntry{},
	}
	snap, ok := s.privilegedObs(ctx)
	if !ok {
		resp.Errors = []string{"本机连接跟踪数据源暂不可用。"}
		return resp, nil
	}
	ct := snap.Conntrack
	resp.Available = ct.Available
	resp.Source = ct.Source
	resp.Count = ct.Count
	resp.Max = ct.Max
	resp.Truncated = ct.Truncated
	if !snap.CollectedAt.IsZero() {
		resp.CollectedAt = snap.CollectedAt.UnixMilli()
	}
	if len(ct.Items) > 0 {
		resp.Items = ct.Items
	}
	if len(ct.Errors) > 0 {
		resp.Errors = ct.Errors
	}
	return resp, nil
}

// buildFirewallLogEvents aggregates kernel firewall drop/reject logs into
// Security Center events grouped by source IP, target port, and rule prefix.
func buildFirewallLogEvents(entries []hostfacts.FirewallLogEntry, resolved map[string]bool, nowMs int64) ([]changes.SecurityEvent, int64, int64) {
	type agg struct {
		id       string
		first    hostfacts.FirewallLogEntry
		latestTs int64
		count    int64
	}
	groups := map[string]*agg{}
	var eventsToday int64
	var blockedHits int64
	cutoff := nowMs - 24*60*60*1000

	for _, e := range entries {
		// Only surface blocked/dropped/rejected hits as security events.
		if e.Action != "drop" && e.Action != "reject" {
			continue
		}
		ts := e.Timestamp
		if ts <= 0 {
			ts = nowMs
		}
		if ts >= cutoff {
			eventsToday++
		}
		blockedHits++

		key := fmt.Sprintf("%s|%s|%d|%s|%s", e.SrcIP, e.Protocol, e.DstPort, e.Chain, e.Rule)
		g, ok := groups[key]
		if !ok {
			sum := sha256.Sum256([]byte("fwlog-group|" + key))
			g = &agg{
				id:       "fwlog-" + hex.EncodeToString(sum[:8]),
				first:    e,
				latestTs: ts,
				count:    1,
			}
			groups[key] = g
		} else {
			g.count++
			if ts > g.latestTs {
				g.latestTs = ts
				g.first = e
			}
		}
	}

	out := make([]changes.SecurityEvent, 0, len(groups))
	for _, g := range groups {
		e := g.first
		severity, category, title := classifyFirewallDrop(e, g.count)
		sig := e.Prefix
		if sig == "" {
			sig = "netfilter-" + e.Action
		}
		var sigPtr *string
		if sig != "" {
			v := sig
			sigPtr = &v
		}
		srcIP := e.SrcIP
		dstIP := e.DstIP
		ifaceDesc := ""
		if e.InIface != "" {
			ifaceDesc = "入接口 " + e.InIface + " · "
		}
		desc := fmt.Sprintf("%s%s %s -> %s（规则 %s，共命中 %d 次）",
			ifaceDesc,
			e.Protocol,
			formatAddrPort(e.SrcIP, e.SrcPort),
			formatAddrPort(e.DstIP, e.DstPort),
			sig,
			g.count,
		)
		cnt := int(g.count)
		out = append(out, changes.SecurityEvent{
			ID:          g.id,
			Ts:          g.latestTs,
			Severity:    severity,
			Category:    category,
			Title:       title,
			Description: desc,
			SourceIP:    &srcIP,
			TargetIP:    &dstIP,
			Signature:   sigPtr,
			Action:      "blocked",
			Count:       &cnt,
			Resolved:    resolved[g.id],
		})
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Resolved != out[j].Resolved {
			return !out[i].Resolved
		}
		if out[i].Ts != out[j].Ts {
			return out[i].Ts > out[j].Ts
		}
		ci, cj := 0, 0
		if out[i].Count != nil {
			ci = *out[i].Count
		}
		if out[j].Count != nil {
			cj = *out[j].Count
		}
		return ci > cj
	})
	if len(out) > 100 {
		out = out[:100]
	}
	return out, eventsToday, blockedHits
}

func classifyFirewallDrop(e hostfacts.FirewallLogEntry, count int64) (severity, category, title string) {
	sensitivePorts := map[int]string{
		22:   "SSH",
		23:   "Telnet",
		445:  "SMB",
		1433: "MSSQL",
		3306: "MySQL",
		3389: "RDP",
		5900: "VNC",
		6379: "Redis",
		8291: "Winbox",
	}
	if svc, ok := sensitivePorts[e.DstPort]; ok {
		if count >= 10 {
			return "critical", "bruteforce", fmt.Sprintf("疑似 %s 暴力探测被防火墙拦截（:%d）", svc, e.DstPort)
		}
		return "high", "bruteforce", fmt.Sprintf("外部 %s 敏感端口连接被拦截（:%d）", svc, e.DstPort)
	}
	if count >= 20 {
		return "high", "recon", fmt.Sprintf("高频端口探测被拦截（%s:%d）", e.Protocol, e.DstPort)
	}
	if isPublicIP(e.SrcIP) {
		if e.DstPort > 0 {
			return "medium", "recon", fmt.Sprintf("公网入站连接被防火墙拦截（%s:%d）", e.Protocol, e.DstPort)
		}
		return "medium", "policy", fmt.Sprintf("公网 %s 流量命中拦截策略", e.Protocol)
	}
	if e.DstPort > 0 {
		return "low", "policy", fmt.Sprintf("内网流量命中防火墙拦截（%s:%d）", e.Protocol, e.DstPort)
	}
	return "low", "policy", fmt.Sprintf("防火墙拦截 %s 流量", e.Protocol)
}

func isPublicIP(raw string) bool {
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return false
	}
	return !addr.IsPrivate() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast() && !addr.IsLinkLocalMulticast() && !addr.IsMulticast()
}

func formatAddrPort(ip string, port int) string {
	if port <= 0 {
		return ip
	}
	if strings.Contains(ip, ":") {
		return fmt.Sprintf("[%s]:%d", ip, port)
	}
	return fmt.Sprintf("%s:%d", ip, port)
}

func loadResolvedSecurityEvents(ctx context.Context, db *sql.DB) map[string]bool {
	out := map[string]bool{}
	if db == nil {
		return out
	}
	var raw string
	if err := db.QueryRowContext(ctx, `SELECT value FROM kv WHERE key = ?`, securityResolvedKVKey).Scan(&raw); err != nil {
		return out
	}
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

func saveResolvedSecurityEvent(ctx context.Context, db *sql.DB, id string, resolved bool) error {
	if db == nil {
		return changes.NewAppError(503, "DB_UNAVAILABLE", "当前实例未启用本地持久化存储。")
	}
	state := loadResolvedSecurityEvents(ctx, db)
	if resolved {
		state[id] = true
		if len(state) > 500 {
			// Keep map bounded.
			trimmed := map[string]bool{id: true}
			for k := range state {
				if len(trimmed) >= 400 {
					break
				}
				trimmed[k] = true
			}
			state = trimmed
		}
	} else {
		delete(state, id)
	}
	encoded, err := json.Marshal(state)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `INSERT INTO kv(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, securityResolvedKVKey, string(encoded))
	return err
}

func computeLiveSecurityScore(boundaryActive, loggingActive bool, unresolved int64) int {
	score := 55
	if boundaryActive {
		score += 25
	}
	if loggingActive {
		score += 15
	}
	if unresolved == 0 {
		score += 5
	} else {
		penalty := int(unresolved) * 3
		if penalty > 25 {
			penalty = 25
		}
		score -= penalty
	}
	if score < 15 {
		score = 15
	}
	if score > 100 {
		score = 100
	}
	return score
}
