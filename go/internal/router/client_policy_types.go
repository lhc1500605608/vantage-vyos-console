package router

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
	"unicode"
	"unicode/utf8"

	"vantage/internal/model"
)

const (
	policyMinKbps    = 64
	policyMaxKbps    = 1000000
	policyMaxWindows = 8
	// Each policy can emit shaping and dual-stack firewall leaves; 24 active
	// policies stay within guardd's 512-operation transaction ceiling.
	policyMaxRows      = 24
	policyManagedTag   = "[VP:schedule:"
	policyQoSPrefix    = "vantage-client-"
	policyQoSEgressKey = "egress"
)

type PolicyWindow struct {
	Days  []int  `json:"days"`
	Start string `json:"start"`
	End   string `json:"end"`
}

type PolicyRuntime struct {
	State            string `json:"state"`
	Message          string `json:"message,omitempty"`
	BlockedNow       bool   `json:"blockedNow"`
	RateApplied      bool   `json:"rateApplied"`
	NextTransitionAt *int64 `json:"nextTransitionAt,omitempty"`
}

type ClientPolicy struct {
	ClientID        string         `json:"clientId"`
	UploadKbps      int            `json:"uploadKbps"`
	DownloadKbps    int            `json:"downloadKbps"`
	ScheduleEnabled bool           `json:"scheduleEnabled"`
	Windows         []PolicyWindow `json:"windows"`
	Timezone        string         `json:"timezone"`
	UpdatedAt       int64          `json:"updatedAt"`
	Runtime         PolicyRuntime  `json:"runtime"`

	desired       bool
	lastSyncAt    int64
	lastSuccessAt int64
	lastError     string
	lastStatus    string
	rateApplied   bool
	blockedNow    bool
}

type policySyncStatus struct {
	State         string `json:"state"`
	LastAttemptAt *int64 `json:"lastAttemptAt,omitempty"`
	LastSuccessAt *int64 `json:"lastSuccessAt,omitempty"`
	LastError     string `json:"lastError,omitempty"`
}

type clientPoliciesResponse struct {
	Mode      string           `json:"mode"`
	Supported bool             `json:"supported"`
	Reason    string           `json:"reason,omitempty"`
	Timezone  string           `json:"timezone"`
	Sync      policySyncStatus `json:"sync"`
	Items     []ClientPolicy   `json:"items"`
}

type clientPolicyInput struct {
	UploadKbps      int            `json:"uploadKbps"`
	DownloadKbps    int            `json:"downloadKbps"`
	ScheduleEnabled bool           `json:"scheduleEnabled"`
	Windows         []PolicyWindow `json:"windows"`
	Timezone        string         `json:"timezone"`
}

var policyClockPattern = regexp.MustCompile(`^([01][0-9]|2[0-3]):([0-5][0-9])$`)
var policyLegacyIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func policyValidationError(message string) error {
	return model.NewAppError(http.StatusBadRequest, "VALIDATION_ERROR", message)
}

// normalizePolicyClientID mirrors the metadata id canonicalization so a policy
// can be saved for a currently offline terminal and follows its MAC later.
func normalizePolicyClientID(raw string) (string, error) {
	id := strings.TrimSpace(raw)
	if id == "" || len(id) > 128 {
		return "", policyValidationError("终端标识无效。")
	}
	if rest, ok := strings.CutPrefix(id, "mac:"); ok {
		mac, err := net.ParseMAC(rest)
		if err != nil || len(mac) != 6 {
			return "", policyValidationError("终端标识无效。")
		}
		return "mac:" + strings.ToLower(mac.String()), nil
	}
	if rest, ok := strings.CutPrefix(id, "ip:"); ok {
		addr, err := netip.ParseAddr(rest)
		if err != nil || addr.Zone() != "" {
			return "", policyValidationError("终端标识无效。")
		}
		return "ip:" + addr.Unmap().String(), nil
	}
	if addr, err := netip.ParseAddr(id); err == nil && addr.Zone() == "" {
		return "ip:" + addr.Unmap().String(), nil
	}
	if policyLegacyIDPattern.MatchString(id) {
		return id, nil
	}
	return "", policyValidationError("终端标识无效。")
}

func parsePolicyClock(raw string) (int, bool) {
	m := policyClockPattern.FindStringSubmatch(raw)
	if m == nil {
		return 0, false
	}
	h, _ := strconv.Atoi(m[1])
	min, _ := strconv.Atoi(m[2])
	return h*60 + min, true
}

func normalizePolicyInput(in *clientPolicyInput) error {
	if in.UploadKbps != 0 && (in.UploadKbps < policyMinKbps || in.UploadKbps > policyMaxKbps) {
		return policyValidationError("上传限速须为 64–1000000 kbps，0 表示不限。")
	}
	if in.DownloadKbps != 0 && (in.DownloadKbps < policyMinKbps || in.DownloadKbps > policyMaxKbps) {
		return policyValidationError("下载限速须为 64–1000000 kbps，0 表示不限。")
	}
	in.Timezone = strings.TrimSpace(in.Timezone)
	if in.Timezone == "" || len(in.Timezone) > 64 || in.Timezone == "Local" {
		return policyValidationError("时区无效。")
	}
	if _, err := time.LoadLocation(in.Timezone); err != nil {
		return policyValidationError("时区无效。")
	}
	if len(in.Windows) > policyMaxWindows {
		return policyValidationError("断网时段最多 8 组。")
	}
	clean := make([]PolicyWindow, 0, len(in.Windows))
	seen := map[string]bool{}
	for _, w := range in.Windows {
		if w.Start != strings.TrimSpace(w.Start) || w.End != strings.TrimSpace(w.End) {
			return policyValidationError("时段格式无效。")
		}
		if _, ok := parsePolicyClock(w.Start); !ok {
			return policyValidationError("开始时间无效。")
		}
		if _, ok := parsePolicyClock(w.End); !ok {
			return policyValidationError("结束时间无效。")
		}
		if w.Start == w.End {
			return policyValidationError("开始与结束时间不能相同。")
		}
		if len(w.Days) == 0 {
			return policyValidationError("每个时段至少选择一天。")
		}
		days := make([]int, 0, len(w.Days))
		used := map[int]bool{}
		for _, day := range w.Days {
			if day < 1 || day > 7 {
				return policyValidationError("星期必须在周一至周日之间。")
			}
			if !used[day] {
				used[day] = true
				days = append(days, day)
			}
		}
		sort.Ints(days)
		key := w.Start + "-" + w.End + "-" + joinPolicyDays(days)
		if seen[key] {
			continue
		}
		seen[key] = true
		clean = append(clean, PolicyWindow{Days: days, Start: w.Start, End: w.End})
	}
	in.Windows = clean
	if in.UploadKbps == 0 && in.DownloadKbps == 0 && (!in.ScheduleEnabled || len(clean) == 0) {
		return policyValidationError("请设置限速或启用至少一个断网时段。")
	}
	if in.ScheduleEnabled && len(clean) == 0 {
		return policyValidationError("请至少添加一个断网时段。")
	}
	return nil
}

func joinPolicyDays(days []int) string {
	parts := make([]string, len(days))
	for i, day := range days {
		parts[i] = strconv.Itoa(day)
	}
	return strings.Join(parts, ",")
}

func normalizePolicyText(raw string, max int, field string) (string, error) {
	value := strings.TrimSpace(raw)
	if !utf8.ValidString(value) {
		return "", policyValidationError(field + "无效。")
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return "", policyValidationError(field + "包含无效字符。")
		}
	}
	if utf8.RuneCountInString(value) > max {
		return "", policyValidationError(field + "过长。")
	}
	return value, nil
}

func policyISOWeekday(day time.Weekday) int {
	if day == time.Sunday {
		return 7
	}
	return int(day)
}

// policyScheduleAt evaluates unioned weekly offline windows in the policy's IANA
// timezone. A window whose end is not after its start continues on the next day.
func policyScheduleAt(p ClientPolicy, now time.Time) (active bool, next *time.Time, err error) {
	loc, err := time.LoadLocation(p.Timezone)
	if err != nil {
		return false, nil, err
	}
	if !p.ScheduleEnabled || len(p.Windows) == 0 {
		return false, nil, nil
	}
	local := now.In(loc)
	weekday := policyISOWeekday(local.Weekday())
	minute := local.Hour()*60 + local.Minute()
	prev := weekday - 1
	if prev == 0 {
		prev = 7
	}
	type expanded struct {
		window   PolicyWindow
		startMin int
		endMin   int
	}
	windows := make([]expanded, 0, len(p.Windows))
	daySet := map[int]bool{}
	for _, w := range p.Windows {
		s, ok1 := parsePolicyClock(w.Start)
		e, ok2 := parsePolicyClock(w.End)
		if !ok1 || !ok2 || s == e {
			continue
		}
		windows = append(windows, expanded{window: w, startMin: s, endMin: e})
		for _, d := range w.Days {
			daySet[d] = true
		}
	}
	for _, w := range windows {
		contains := func(d int) bool {
			for _, v := range w.window.Days {
				if v == d {
					return true
				}
			}
			return false
		}
		if w.endMin > w.startMin {
			if contains(weekday) && minute >= w.startMin && minute < w.endMin {
				active = true
			}
		} else {
			if contains(weekday) && minute >= w.startMin {
				active = true
			}
			if contains(prev) && minute < w.endMin {
				active = true
			}
		}
	}
	// Candidate wall-clock boundaries around now. Generating both today's and
	// adjacent dates handles overnight windows, DST and week wrap deterministically.
	base := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, loc)
	for offset := -1; offset <= 8; offset++ {
		date := base.AddDate(0, 0, offset)
		d := policyISOWeekday(date.Weekday())
		for _, w := range windows {
			hasDay := false
			for _, v := range w.window.Days {
				if v == d {
					hasDay = true
				}
			}
			add := func(onDate time.Time, minuteOfDay int) {
				candidate := time.Date(onDate.Year(), onDate.Month(), onDate.Day(), minuteOfDay/60, minuteOfDay%60, 0, 0, loc)
				if candidate.After(now) && (next == nil || candidate.Before(*next)) {
					copy := candidate
					next = &copy
				}
			}
			if hasDay {
				add(date, w.startMin)
				if w.endMin > w.startMin {
					add(date, w.endMin)
				}
			}
			if w.endMin <= w.startMin && hasDay {
				add(date.AddDate(0, 0, 1), w.endMin)
			}
		}
	}
	_ = daySet
	return active, next, nil
}

func encodePolicyWindows(windows []PolicyWindow) string {
	if len(windows) == 0 {
		return "[]"
	}
	raw, err := json.Marshal(windows)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

func decodePolicyWindows(raw string) []PolicyWindow {
	windows := []PolicyWindow{}
	if err := json.Unmarshal([]byte(raw), &windows); err != nil || windows == nil {
		return []PolicyWindow{}
	}
	return windows
}

func ensureClientPolicySchema(db *sql.DB) error {
	_, err := db.Exec(`
CREATE TABLE IF NOT EXISTS client_policies (
 client_id TEXT PRIMARY KEY,
 upload_kbps INTEGER NOT NULL DEFAULT 0,
 download_kbps INTEGER NOT NULL DEFAULT 0,
 schedule_enabled INTEGER NOT NULL DEFAULT 0,
 windows_json TEXT NOT NULL DEFAULT '[]',
 timezone TEXT NOT NULL DEFAULT 'UTC',
 desired INTEGER NOT NULL DEFAULT 1,
 updated_at INTEGER NOT NULL,
 last_sync_at INTEGER NOT NULL DEFAULT 0,
 last_success_at INTEGER NOT NULL DEFAULT 0,
 last_error TEXT NOT NULL DEFAULT '',
 last_status TEXT NOT NULL DEFAULT 'pending',
 rate_applied INTEGER NOT NULL DEFAULT 0,
 blocked_now INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS client_policy_state (
 id INTEGER PRIMARY KEY CHECK (id = 1),
 qos_signature TEXT NOT NULL DEFAULT '',
 last_attempt_at INTEGER NOT NULL DEFAULT 0,
 last_success_at INTEGER NOT NULL DEFAULT 0,
 last_error TEXT NOT NULL DEFAULT ''
);
INSERT OR IGNORE INTO client_policy_state (id) VALUES (1);
`)
	return err
}

func loadClientPolicies(ctx context.Context, db *sql.DB, includeTombstones bool) ([]ClientPolicy, error) {
	query := `SELECT client_id, upload_kbps, download_kbps, schedule_enabled, windows_json, timezone, desired,
		updated_at, last_sync_at, last_success_at, last_error, last_status, rate_applied, blocked_now FROM client_policies`
	if !includeTombstones {
		query += ` WHERE desired = 1`
	}
	query += ` ORDER BY client_id ASC`
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []ClientPolicy{}
	for rows.Next() {
		var p ClientPolicy
		var schedule, desired, rateApplied, blocked int
		var windows string
		if err := rows.Scan(&p.ClientID, &p.UploadKbps, &p.DownloadKbps, &schedule, &windows, &p.Timezone, &desired,
			&p.UpdatedAt, &p.lastSyncAt, &p.lastSuccessAt, &p.lastError, &p.lastStatus, &rateApplied, &blocked); err != nil {
			return nil, err
		}
		p.ScheduleEnabled, p.desired = schedule != 0, desired != 0
		p.rateApplied, p.blockedNow = rateApplied != 0, blocked != 0
		p.Windows = decodePolicyWindows(windows)
		p.Runtime = PolicyRuntime{State: p.lastStatus, Message: p.lastError, BlockedNow: p.blockedNow, RateApplied: p.rateApplied}
		if p.Runtime.State == "" {
			p.Runtime.State = "pending"
		}
		items = append(items, p)
	}
	return items, rows.Err()
}

func loadQoSSignature(ctx context.Context, db *sql.DB) (signature, lastError string, err error) {
	err = db.QueryRowContext(ctx, `SELECT qos_signature, last_error FROM client_policy_state WHERE id = 1`).Scan(&signature, &lastError)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	return signature, lastError, err
}

func savePolicyRuntime(ctx context.Context, db *sql.DB, p ClientPolicy) error {
	state := p.lastStatus
	if state == "" {
		state = "pending"
	}
	_, err := db.ExecContext(ctx, `UPDATE client_policies SET last_sync_at=?, last_success_at=?, last_error=?, last_status=?, rate_applied=?, blocked_now=? WHERE client_id=?`,
		p.lastSyncAt, p.lastSuccessAt, p.lastError, state, boolInt(p.rateApplied), boolInt(p.blockedNow), p.ClientID)
	return err
}

func saveQoSState(ctx context.Context, db *sql.DB, signature string, attemptAt int64, lastError string, successAt *int64) error {
	if successAt != nil {
		_, err := db.ExecContext(ctx, `UPDATE client_policy_state SET qos_signature=?, last_attempt_at=?, last_error=?, last_success_at=? WHERE id=1`, signature, attemptAt, lastError, *successAt)
		return err
	}
	_, err := db.ExecContext(ctx, `UPDATE client_policy_state SET last_attempt_at=?, last_error=? WHERE id=1`, attemptAt, lastError)
	return err
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func (m *Module) policySupported() (bool, string) {
	if m.router == nil || m.router.Mode() != "live" {
		return false, "演示模式不写入路由器。"
	}
	if m.policies == nil || m.policies.live == nil || m.policies.live.backend == nil {
		return false, "当前未连接路由器写入通道。"
	}
	_, guardOK := m.policies.live.backend.(*GuardBackend)
	_, directOK := m.policies.live.backend.(*DirectBackend)
	if !guardOK && !directOK {
		return false, "当前未连接路由器写入通道。"
	}
	return true, ""
}
