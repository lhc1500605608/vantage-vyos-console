package telemetry

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func newTestService(t *testing.T, cfg Config) (*Service, *sql.DB, time.Time) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "telemetry-test.sqlite")
	db, err := sql.Open("sqlite", dbPath+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	svc := New(db, cfg)
	svc.now = func() time.Time { return now }
	if err := EnsureSchema(context.Background(), db); err != nil {
		t.Fatalf("ensure schema: %v", err)
	}
	return svc, db, now
}

func strPtr(value string) *string { return &value }

func makeFlow(ts int64) FlowInsert {
	return FlowInsert{
		Ts:            ts,
		ClientID:      strPtr("dev-lin-mbp"),
		ClientName:    "林晓的 MacBook Pro",
		SrcIP:         "10.10.10.36",
		SrcPort:       51000,
		DstIP:         "198.51.100.80",
		DstPort:       443,
		Protocol:      ProtocolTCP,
		Domain:        strPtr("www.example.org"),
		App:           "HTTPS 浏览",
		Category:      "网页浏览",
		UploadBytes:   1000,
		DownloadBytes: 2000,
		Packets:       5,
		DurationMs:    100,
		Action:        ActionAllow,
		Risk:          RiskLow,
	}
}

func insertFlows(t *testing.T, svc *Service, flows ...FlowInsert) {
	t.Helper()
	count, err := svc.InsertFlows(context.Background(), flows)
	if err != nil {
		t.Fatalf("insert flows: %v", err)
	}
	if count != len(flows) {
		t.Fatalf("inserted %d, want %d", count, len(flows))
	}
}

func requireAPIError(t *testing.T, err error, status int, code string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %d %s, got nil", status, code)
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *APIError, got %T: %v", err, err)
	}
	if apiErr.Status != status || apiErr.Code != code {
		t.Fatalf("got %d %s (%s), want %d %s", apiErr.Status, apiErr.Code, apiErr.Message, status, code)
	}
}

func TestParseIngestBodyDefaults(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	body := []byte(`{"flows":[{"srcIp":"10.0.0.1","dstIp":"10.0.0.2","dstPort":443}]}`)
	flows, err := ParseIngestBody(body, now)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(flows) != 1 {
		t.Fatalf("len=%d", len(flows))
	}
	got := flows[0]
	if got.Ts != now.UnixMilli() || got.ClientName != "10.0.0.1" || got.ClientID != nil {
		t.Fatalf("unexpected defaults: %+v", got)
	}
	if got.Protocol != ProtocolOther || got.App != "HTTPS 加密流量" || got.Category != "网页浏览" {
		t.Fatalf("unexpected classification defaults: protocol=%s app=%s category=%s", got.Protocol, got.App, got.Category)
	}
	if got.SrcPort != 0 || got.UploadBytes != 0 || got.DownloadBytes != 0 || got.Packets != 0 || got.DurationMs != 0 {
		t.Fatalf("unexpected numeric defaults: %+v", got)
	}
	if got.Action != ActionAllow || got.Risk != RiskLow {
		t.Fatalf("unexpected action/risk defaults: %s/%s", got.Action, got.Risk)
	}
	if got.Domain != nil || got.RiskReason != nil || got.Rule != nil || got.Country != nil || got.ASN != nil {
		t.Fatalf("expected nil optional fields: %+v", got)
	}
}

func TestParseIngestBodyFullAndTrimmed(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ts := now.UnixMilli() - 1234
	body := []byte(fmt.Sprintf(`{"flows":[{
		"ts":%d,"clientId":"  dev-1  ","clientName":"  终端  ","srcIp":" 2001:db8::1 ","dstIp":" 192.0.2.9 ",
		"srcPort":50000,"dstPort":8443,"protocol":"UDP","domain":" Example.COM ","app":" My App ","category":" 类别 ",
		"uploadBytes":12,"downloadBytes":34,"packets":5,"durationMs":99,"action":"reject","risk":"critical",
		"riskReason":" reason ","rule":" R ","country":" CN ","asn":" AS1 "}]}`, ts))
	flows, err := ParseIngestBody(body, now)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	got := flows[0]
	if got.Ts != ts || got.SrcIP != "2001:db8::1" || got.DstIP != "192.0.2.9" || got.SrcPort != 50000 || got.DstPort != 8443 {
		t.Fatalf("unexpected identity fields: %+v", got)
	}
	if got.ClientID == nil || *got.ClientID != "dev-1" || got.ClientName != "终端" || got.Protocol != ProtocolUDP {
		t.Fatalf("unexpected trimmed fields: %+v", got)
	}
	if got.Domain == nil || *got.Domain != "Example.COM" || got.App != "My App" || got.Category != "类别" {
		t.Fatalf("unexpected app/domain: %+v", got)
	}
	if got.UploadBytes != 12 || got.DownloadBytes != 34 || got.Packets != 5 || got.DurationMs != 99 {
		t.Fatalf("unexpected counters: %+v", got)
	}
	if got.Action != ActionReject || got.Risk != RiskCritical {
		t.Fatalf("unexpected action/risk: %s/%s", got.Action, got.Risk)
	}
	if got.RiskReason == nil || *got.RiskReason != "reason" || got.Rule == nil || *got.Rule != "R" ||
		got.Country == nil || *got.Country != "CN" || got.ASN == nil || *got.ASN != "AS1" {
		t.Fatalf("unexpected nullable strings: %+v", got)
	}
}

func TestParseIngestBodyPortClassification(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		extra    string
		app      string
		category string
	}{
		{`,"dstPort":22,"protocol":"TCP"`, "SSH 管理", "网络基础"},
		{`,"dstPort":9999,"protocol":"TCP"`, "未知 TCP 流量", "其他"},
		{`,"dstPort":9999,"protocol":"UDP"`, "UDP 加密/实时流量", "其他"},
		{`,"dstPort":5000,"protocol":"ICMP"`, "ICMP 探测", "网络基础"},
		{`,"dstPort":443`, "HTTPS 加密流量", "网页浏览"},
		{`,"dstPort":51820,"protocol":"UDP"`, "WireGuard", "安全隧道"},
	}
	for _, tc := range cases {
		body := []byte(`{"flows":[{"srcIp":"10.0.0.1","dstIp":"10.0.0.2"` + tc.extra + `}]}`)
		flows, err := ParseIngestBody(body, now)
		if err != nil {
			t.Fatalf("%s: %v", tc.extra, err)
		}
		if flows[0].App != tc.app || flows[0].Category != tc.category {
			t.Errorf("%s: got %s/%s, want %s/%s", tc.extra, flows[0].App, flows[0].Category, tc.app, tc.category)
		}
	}
}

func TestParseIngestBodyRejectsHostileOrMalformedInput(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()
	valid := `{"srcIp":"10.0.0.1","dstIp":"10.0.0.2","dstPort":443}`
	with := func(extra string) string {
		return `{"flows":[{` + strings.TrimPrefix(valid, "{")[:len(valid)-2] + extra + `}]}`
	}
	muts := map[string]string{
		"not json":           `{`,
		"top level array":    `[]`,
		"top level null":     `null`,
		"missing flows":      `{}`,
		"flows not array":    `{"flows":{}}`,
		"empty flows":        `{"flows":[]}`,
		"null flow":          `{"flows":[null]}`,
		"unknown top field":  `{"flows":[{` + strings.TrimPrefix(valid, "{") + `],"extra":1}`,
		"unknown flow field": with(`,"extra":1`),
		"prototype key":      with(`,"__proto__":{"polluted":true}`),
		"missing srcIp":      `{"flows":[{"dstIp":"10.0.0.2","dstPort":443}]}`,
		"missing dstIp":      `{"flows":[{"srcIp":"10.0.0.1","dstPort":443}]}`,
		"missing dstPort":    `{"flows":[{"srcIp":"10.0.0.1","dstIp":"10.0.0.2"}]}`,
		"invalid srcIp":      with(`,"srcIp":"not-an-ip"`),
		"null srcIp":         with(`,"srcIp":null`),
		"numeric srcIp":      with(`,"srcIp":123`),
		"srcIp with zone":    with(`,"srcIp":"fe80::1%eth0"`),
		"numeric clientId":   with(`,"clientId":7`),
		"null clientName":    with(`,"clientName":null`),
		"empty clientName":   with(`,"clientName":"   "`),
		"long clientName":    with(`,"clientName":"` + strings.Repeat("a", 121) + `"`),
		"null app":           with(`,"app":null`),
		"empty app":          with(`,"app":"  "`),
		"empty category":     with(`,"category":""`),
		"null category":      with(`,"category":null`),
		"proto lower":        with(`,"protocol":"tcp"`),
		"proto null":         with(`,"protocol":null`),
		"bad action":         with(`,"action":"drop"`),
		"bad risk":           with(`,"risk":"none"`),
		"port too large":     with(`,"dstPort":65536`),
		"port negative":      with(`,"srcPort":-1`),
		"port string":        with(`,"dstPort":"443"`),
		"port fraction":      with(`,"dstPort":443.5`),
		"port null":          with(`,"dstPort":null`),
		"bytes negative":     with(`,"uploadBytes":-1`),
		"bytes fraction":     with(`,"downloadBytes":1.5`),
		"bytes unsafe":       with(`,"packets":9007199254740992`),
		"bytes string":       with(`,"durationMs":"5"`),
		"ts null":            with(`,"ts":null`),
		"ts zero":            with(`,"ts":0`),
		"ts negative":        with(`,"ts":-5`),
		"ts string":          with(`,"ts":"1750000000000"`),
		"ts too far future":  with(fmt.Sprintf(`,"ts":%d`, nowMs+300_001)),
		"ts too old":         with(fmt.Sprintf(`,"ts":%d`, nowMs-366*86_400_000-1)),
		"bad riskReason":     with(`,"riskReason":42`),
		"long rule":          with(`,"rule":"` + strings.Repeat("b", 121) + `"`),
		"truncated json":     `{"flows":[{`,
		"trailing garbage":   `{"flows":[{` + strings.TrimPrefix(valid, "{") + `}]} garbage`,
		"second top object":  `{"flows":[{` + strings.TrimPrefix(valid, "{") + `}]}{"flows":[]}`,
		"500 plus one flows": `{"flows":[` + strings.Repeat(valid+",", 500) + valid + `]}`,
	}
	for name, body := range muts {
		t.Run(name, func(t *testing.T) {
			_, err := ParseIngestBody([]byte(body), now)
			requireAPIError(t, err, 400, "VALIDATION_ERROR")
		})
	}
}

func TestParseIngestBodyBoundaries(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()
	tests := []struct {
		name string
		body string
		ok   bool
	}{
		{"future boundary ok", fmt.Sprintf(`{"flows":[{"srcIp":"10.0.0.1","dstIp":"10.0.0.2","dstPort":443,"ts":%d}]}`, nowMs+300_000), true},
		{"old boundary ok", fmt.Sprintf(`{"flows":[{"srcIp":"10.0.0.1","dstIp":"10.0.0.2","dstPort":443,"ts":%d}]}`, nowMs-366*86_400_000), true},
		{"max safe integer ok", `{"flows":[{"srcIp":"10.0.0.1","dstIp":"10.0.0.2","dstPort":443,"packets":9007199254740991}]}`, true},
		{"exponential integer ok", `{"flows":[{"srcIp":"10.0.0.1","dstIp":"10.0.0.2","dstPort":1e2,"packets":1.0}]}`, true},
		{"rate limit max batch", `{"flows":[` + strings.Repeat(`{"srcIp":"10.0.0.1","dstIp":"10.0.0.2","dstPort":443},`, 499) + `{"srcIp":"10.0.0.1","dstIp":"10.0.0.2","dstPort":443}]}`, true},
		{"null nullable fields ok", `{"flows":[{"srcIp":"10.0.0.1","dstIp":"10.0.0.2","dstPort":443,"clientId":null,"domain":null,"riskReason":null,"rule":null,"country":null,"asn":null}]}`, true},
		{"empty domain allowed", `{"flows":[{"srcIp":"10.0.0.1","dstIp":"10.0.0.2","dstPort":443,"domain":""}]}`, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			flows, err := ParseIngestBody([]byte(tc.body), now)
			if tc.ok && err != nil {
				t.Fatalf("expected ok, got %v", err)
			}
			if tc.ok && len(flows) == 0 {
				t.Fatal("expected flows")
			}
		})
	}
	flows, _ := ParseIngestBody([]byte(`{"flows":[{"srcIp":"10.0.0.1","dstIp":"10.0.0.2","dstPort":1e2,"packets":1.0}]}`), now)
	if flows[0].DstPort != 100 || flows[0].Packets != 1 {
		t.Fatalf("exponent/integral float not decoded: %+v", flows[0])
	}
}

func TestCSVCell(t *testing.T) {
	cases := map[string]string{
		"plain":             "plain",
		"":                  "",
		"=1+2":              "'=1+2",
		"+SUM(A1)":          "'+SUM(A1)",
		"-2+3":              "'-2+3",
		"@cmd":              "'@cmd",
		"   =cmd":           "'   =cmd",
		"\t=cmd":            "'\t=cmd",
		"\n=cmd":            "\"'\n=cmd\"",
		"\u00a0=cmd":        "'\u00a0=cmd",
		"a,b":               `"a,b"`,
		"a\"b":              `"a""b"`,
		"a\r\nb":            "\"a\r\nb\"",
		"a=b":               "a=b",
		"normal - dash":     "normal - dash",
		"-":                 "'-",
		"=HYPERLINK(\"x\")": "\"'=HYPERLINK(\"\"x\"\")\"",
	}
	for input, want := range cases {
		if got := csvCell(input); got != want {
			t.Errorf("csvCell(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestExportCSVWithBOMNeutralizationAndEscaping(t *testing.T) {
	svc, _, now := newTestService(t, Config{})
	first := makeFlow(now.UnixMilli() - 5*60_000)
	first.ClientName = "=HYPERLINK(\"http://evil.example\",\"click\")"
	first.App = "@SUM(1,2)"
	first.Category = "+cmd|' /C calc'!A0"
	first.Domain = strPtr("-evil.example")
	first.RiskReason = strPtr("\t=1+1")
	first.Rule = strPtr("a,b\"c")
	second := makeFlow(now.UnixMilli() - 10*60_000)
	second.Domain = nil
	second.RiskReason = nil
	second.Rule = nil
	insertFlows(t, svc, first, second)

	result, err := svc.ExportCSV(context.Background(), FlowQuery{Range: Range1h})
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if result.Count != 2 || result.Truncated {
		t.Fatalf("count=%d truncated=%v", result.Count, result.Truncated)
	}
	raw := []byte(result.CSV)
	if len(raw) < 3 || raw[0] != 0xEF || raw[1] != 0xBB || raw[2] != 0xBF {
		t.Fatalf("CSV missing UTF-8 BOM: % x", raw[:min(len(raw), 3)])
	}
	if !strings.HasPrefix(result.CSV, "\uFEFF时间 (UTC),终端,源 IP,源端口,目标 IP,目标端口,协议,域名,应用,类别,上行字节,下行字节,数据包,持续时间 (ms),处置,风险,风险说明,命中规则\r\n") {
		t.Fatalf("unexpected header: %q", result.CSV[:min(len(result.CSV), 180)])
	}
	if !strings.HasSuffix(result.CSV, "\r\n") {
		t.Fatal("CSV must end with CRLF")
	}
	lines := strings.Split(strings.TrimSuffix(result.CSV, "\r\n"), "\r\n")
	if len(lines) != 3 {
		// The embedded double-quoted cell contains CRLF only for cells with newlines;
		// none of these test cells do, so there must be exactly header + 2 rows.
		t.Fatalf("expected 3 CSV lines, got %d: %q", len(lines), result.CSV)
	}
	// Leading newline cell is quoted and neutralized.
	row := lines[1]
	if !strings.Contains(row, `"'=HYPERLINK(""http://evil.example"",""click"")"`) {
		t.Errorf("client name not neutralized/quoted: %s", row)
	}
	if !strings.Contains(row, "'@SUM(1,2)") || !strings.Contains(row, "'+cmd|' /C calc'!A0") {
		t.Errorf("app/category not neutralized: %s", row)
	}
	if !strings.Contains(row, "'-evil.example") || !strings.Contains(row, `"a,b""c"`) {
		t.Errorf("domain/rule escaping wrong: %s", row)
	}
	if !strings.HasPrefix(row, "2026-06-01T11:55:00.000Z,") {
		t.Errorf("timestamp not ISO UTC with millis: %s", row)
	}
	secondRow := lines[2]
	if !strings.HasPrefix(secondRow, "2026-06-01T11:50:00.000Z,林晓的 MacBook Pro,10.10.10.36,51000,") {
		t.Errorf("unexpected second row: %s", secondRow)
	}
	if strings.Contains(secondRow, "www.example.org") {
		t.Errorf("domain should have been cleared: %s", secondRow)
	}
	if !strings.Contains(secondRow, ",TCP,,HTTPS 浏览,网页浏览,1000,2000,5,100,allow,low,,\r\n") &&
		!strings.Contains(secondRow+"\r\n", ",TCP,,HTTPS 浏览,网页浏览,1000,2000,5,100,allow,low,,\r\n") {
		t.Errorf("nullable fields should export as empty cells: %q", secondRow)
	}
	// A cell beginning with a newline was neutralized before quoting.
	firstAppRow, err := svc.ExportCSV(context.Background(), FlowQuery{Range: Range1h, Q: "sum(1,2)"})
	if err != nil {
		t.Fatalf("export filtered: %v", err)
	}
	if firstAppRow.Count != 1 || !strings.Contains(firstAppRow.CSV, "'@SUM(1,2)") {
		t.Errorf("filtered export wrong: count=%d csv=%q", firstAppRow.Count, firstAppRow.CSV)
	}
	empty, err := svc.ExportCSV(context.Background(), FlowQuery{Range: Range1h, Q: "no-such-flow"})
	if err != nil {
		t.Fatalf("empty export: %v", err)
	}
	if empty.Count != 0 || empty.Truncated || !strings.HasSuffix(empty.CSV, "命中规则\r\n") {
		t.Errorf("empty export should contain only the header: %+v", empty)
	}
}

func TestCSVNewlineFormulaNeutralization(t *testing.T) {
	svc, _, now := newTestService(t, Config{})
	flow := makeFlow(now.UnixMilli() - 1000)
	flow.RiskReason = strPtr("\n=CMD()")
	insertFlows(t, svc, flow)
	result, err := svc.ExportCSV(context.Background(), FlowQuery{Range: Range1h})
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if !strings.Contains(result.CSV, "\"'\n=CMD()\"") {
		t.Errorf("newline-leading formula not neutralized and quoted: %q", result.CSV)
	}
}

func TestExportCSVTruncatesAt20000(t *testing.T) {
	svc, _, now := newTestService(t, Config{})
	base := now.UnixMilli() - 60_000
	batch := make([]FlowInsert, 0, 20_005)
	for i := 0; i < 20_005; i++ {
		flow := makeFlow(base + int64(i))
		batch = append(batch, flow)
	}
	insertFlows(t, svc, batch...)
	result, err := svc.ExportCSV(context.Background(), FlowQuery{Range: Range1h})
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if result.Count != 20_000 || !result.Truncated {
		t.Fatalf("count=%d truncated=%v, want 20000/true", result.Count, result.Truncated)
	}
	if got := strings.Count(result.CSV, "\r\n"); got != 20_001 {
		t.Fatalf("CSV line endings = %d, want 20001", got)
	}
}

func TestQueryFlowsFiltersSearchPaginationAndOrders(t *testing.T) {
	svc, _, now := newTestService(t, Config{})
	nowMs := now.UnixMilli()

	recent := makeFlow(nowMs - 10_000)
	recent.App = "最近流量"
	recent.Domain = strPtr("recent.example")

	a := makeFlow(nowMs - 10*60_000)
	a.App = "Bilibili"
	a.Category = "影音娱乐"
	a.Domain = strPtr("www.bilibili.com")
	a.Rule = strPtr("FORWARD-10")
	a.RiskReason = strPtr("正常放行")

	b := makeFlow(nowMs - 20*60_000)
	b.ClientID = strPtr("iot-gw")
	b.ClientName = "IoT 环境网关"
	b.SrcIP = "10.20.30.18"
	b.App = "未知 TLS 隧道"
	b.Category = "可疑流量"
	b.Domain = strPtr("nx-sync.example")
	b.DstIP = "203.0.113.184"
	b.Risk = RiskCritical
	b.Action = ActionBlock
	b.Rule = strPtr("FORWARD-50")
	b.RiskReason = strPtr("目标域名命中威胁情报")

	c := makeFlow(nowMs - 2*60*60_000)
	c.ClientID = strPtr("dev-zhou")
	c.ClientName = "周工的 ThinkPad"
	c.SrcIP = "10.10.10.72"
	c.App = "飞书"
	c.Category = "办公协作"
	c.Domain = strPtr("open.feishu.cn")
	c.Risk = RiskMedium
	c.RiskReason = strPtr("大流量上传")

	d := makeFlow(nowMs - 5*60*60_000)
	d.App = "GitHub"
	d.Category = "网页浏览"
	d.Domain = strPtr("github.com")
	d.Risk = RiskHigh
	d.Action = ActionReject
	d.RiskReason = strPtr("拒绝访问")

	e := makeFlow(nowMs - 30*60*60_000)
	e.App = "系统更新"
	e.Category = "系统服务"
	e.Domain = strPtr("updates.example.net")
	e.Risk = RiskHigh
	e.Action = ActionBlock
	e.RiskReason = strPtr("超期流量")

	insertFlows(t, svc, a, b, c, d, e, recent)

	ctx := context.Background()
	names := func(page FlowPage) []string {
		out := make([]string, len(page.Items))
		for i, item := range page.Items {
			out[i] = item.App
		}
		return out
	}
	check := func(name string, query FlowQuery, wantApps []string, wantTotal int) FlowPage {
		t.Helper()
		page, err := svc.QueryFlows(ctx, query)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if page.Total != wantTotal {
			t.Errorf("%s: total=%d, want %d", name, page.Total, wantTotal)
		}
		if got := names(page); !reflect.DeepEqual(got, wantApps) {
			t.Errorf("%s: apps=%v, want %v", name, got, wantApps)
		}
		return page
	}

	check("default 3h newest first", FlowQuery{}, []string{"最近流量", "Bilibili", "未知 TLS 隧道", "飞书"}, 4)
	check("1h", FlowQuery{Range: Range1h}, []string{"最近流量", "Bilibili", "未知 TLS 隧道"}, 3)
	check("24h includes 5h old", FlowQuery{Range: Range24h}, []string{"最近流量", "Bilibili", "未知 TLS 隧道", "飞书", "GitHub"}, 5)
	check("unknown range falls back to 3h", FlowQuery{Range: "bogus"}, []string{"最近流量", "Bilibili", "未知 TLS 隧道", "飞书"}, 4)
	check("search domain case-insensitive", FlowQuery{Range: Range24h, Q: "  NX-SYNC.EXAMPLE "}, []string{"未知 TLS 隧道"}, 1)
	check("search client name", FlowQuery{Q: "林晓"}, []string{"最近流量", "Bilibili"}, 2)
	check("search rule", FlowQuery{Q: "forward-50"}, []string{"未知 TLS 隧道"}, 1)
	check("search risk reason", FlowQuery{Q: "大流量"}, []string{"飞书"}, 1)
	check("search app", FlowQuery{Q: "github", Range: Range24h}, []string{"GitHub"}, 1)
	check("category", FlowQuery{Category: "可疑流量"}, []string{"未知 TLS 隧道"}, 1)
	check("risk medium exact", FlowQuery{Risk: "medium"}, []string{"飞书"}, 1)
	check("risk high includes critical", FlowQuery{Risk: "high", Range: Range24h}, []string{"未知 TLS 隧道", "GitHub"}, 2)
	check("risk low", FlowQuery{Risk: "low"}, []string{"最近流量", "Bilibili"}, 2)
	check("action block", FlowQuery{Action: "block"}, []string{"未知 TLS 隧道"}, 1)
	check("action reject", FlowQuery{Action: "reject", Range: Range24h}, []string{"GitHub"}, 1)
	check("clientId", FlowQuery{ClientID: "dev-zhou"}, []string{"飞书"}, 1)
	check("combined filters", FlowQuery{Q: "nx", Category: "可疑流量", Risk: "critical", Action: "block"}, []string{"未知 TLS 隧道"}, 1)
	check("combined no match", FlowQuery{Q: "nx", Action: "allow"}, []string{}, 0)
	check("SQL injection search is data", FlowQuery{Q: "' OR 1=1 --"}, []string{}, 0)
	check("SQL injection category is data", FlowQuery{Category: "' OR '1'='1"}, []string{}, 0)
	check("SQL injection client is data", FlowQuery{ClientID: "dev-zhou' OR '1'='1"}, []string{}, 0)

	page1 := check("page 1 size 2", FlowQuery{Page: 1, PageSize: 2}, []string{"最近流量", "Bilibili"}, 4)
	if page1.Page != 1 || page1.PageSize != 2 || page1.TotalPages != 2 {
		t.Errorf("page1 metadata wrong: %+v", page1)
	}
	page2 := check("page 2 size 2", FlowQuery{Page: 2, PageSize: 2}, []string{"未知 TLS 隧道", "飞书"}, 4)
	if page2.Page != 2 || page2.TotalPages != 2 {
		t.Errorf("page2 metadata wrong: %+v", page2)
	}
	page3 := check("page 3 empty", FlowQuery{Page: 3, PageSize: 2}, []string{}, 4)
	if page3.Items == nil {
		t.Error("empty items must serialize as [] not null")
	}
	pageBig := check("pageSize clamps to 100", FlowQuery{PageSize: 1000}, []string{"最近流量", "Bilibili", "未知 TLS 隧道", "飞书"}, 4)
	if pageBig.PageSize != 100 {
		t.Errorf("pageSize=%d, want 100", pageBig.PageSize)
	}
	pageDefault := check("invalid page/size use defaults", FlowQuery{Page: -3, PageSize: -1}, []string{"最近流量", "Bilibili", "未知 TLS 隧道", "飞书"}, 4)
	if pageDefault.Page != 1 || pageDefault.PageSize != 20 || pageDefault.TotalPages != 1 {
		t.Errorf("defaults wrong: %+v", pageDefault)
	}

	found, err := svc.QueryFlows(ctx, FlowQuery{Q: "nx-sync.example"})
	if err != nil || len(found.Items) != 1 {
		t.Fatalf("locate inserted flow: %v %v", found, err)
	}
	detail, err := svc.GetFlow(ctx, found.Items[0].ID)
	if err != nil || detail == nil {
		t.Fatalf("get flow: %v %v", detail, err)
	}
	if detail.App != "未知 TLS 隧道" || detail.Domain == nil || *detail.Domain != "nx-sync.example" || detail.Risk != RiskCritical {
		t.Errorf("detail mismatch: %+v", detail)
	}
	if detail.Rule == nil || *detail.Rule != "FORWARD-50" || detail.ClientID == nil || *detail.ClientID != "iot-gw" {
		t.Errorf("detail optional fields mismatch: %+v", detail)
	}
	if missing, err := svc.GetFlow(ctx, 999999); err != nil || missing != nil {
		t.Errorf("missing flow should be nil,nil: %v %v", missing, err)
	}
	_ = d
	_ = e
}

func TestQueryFlowsEmptyResultIsArray(t *testing.T) {
	svc, _, _ := newTestService(t, Config{})
	page, err := svc.QueryFlows(context.Background(), FlowQuery{})
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if page.Items == nil || len(page.Items) != 0 || page.Total != 0 || page.TotalPages != 0 {
		t.Fatalf("unexpected empty page: %+v", page)
	}
	raw, _ := json.Marshal(page)
	if !strings.Contains(string(raw), `"items":[]`) {
		t.Fatalf("items must encode as []: %s", raw)
	}
	insights, err := svc.Insights(context.Background(), "")
	if err != nil {
		t.Fatalf("insights: %v", err)
	}
	if insights.Range != Range3h {
		t.Errorf("range=%s, want 3h", insights.Range)
	}
	raw, _ = json.Marshal(insights)
	for _, needle := range []string{`"categories":[]`, `"apps":[]`, `"topDomains":[]`, `"topClients":[]`, `"totals":{"sessions":0,"bytesUp":0,"bytesDown":0,"blocked":0,"highRisk":0}`} {
		if !strings.Contains(string(raw), needle) {
			t.Errorf("empty insights missing %s: %s", needle, raw)
		}
	}
}
