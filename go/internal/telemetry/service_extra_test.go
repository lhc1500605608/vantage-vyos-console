package telemetry

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestSettingsDefaultsUpdateCleanupAndCaptureDomains(t *testing.T) {
	port := 2055
	svc, _, now := newTestService(t, Config{
		NetFlowHost:           "127.0.0.1",
		NetFlowPort:           &port,
		IngestToken:           "0123456789abcdefghijklmnop",
		NetFlowAllowedSources: []string{"127.0.0.1"},
	})
	ctx := context.Background()

	settings, err := svc.Settings(ctx)
	if err != nil {
		t.Fatalf("settings: %v", err)
	}
	if settings.RetentionDays != 30 || !settings.CaptureDomains {
		t.Fatalf("unexpected defaults: %+v", settings)
	}
	if !settings.Collector.Netflow.Enabled || settings.Collector.Netflow.Port == nil || *settings.Collector.Netflow.Port != 2055 || !settings.Collector.HTTPIngestEnabled {
		t.Fatalf("unexpected collector status: %+v", settings.Collector)
	}

	oldFlow := makeFlow(now.UnixMilli() - 8*msDay)
	oldFlow.App = "old-flow"
	recent := makeFlow(now.UnixMilli() - 60*60_000)
	recent.App = "recent-flow"
	insertFlows(t, svc, oldFlow, recent)

	seven := 7
	updated, err := svc.UpdateSettings(ctx, SettingsPatch{RetentionDays: &seven})
	if err != nil {
		t.Fatalf("update retention: %v", err)
	}
	if updated.RetentionDays != 7 || !updated.CaptureDomains {
		t.Fatalf("unexpected updated settings: %+v", updated)
	}
	count, err := svc.CountFlows(ctx)
	if err != nil || count != 1 {
		t.Fatalf("cleanup did not prune old flow: count=%d err=%v", count, err)
	}

	for _, invalid := range []int{0, 8, 10, 31, 91, -7} {
		value := invalid
		_, err := svc.UpdateSettings(ctx, SettingsPatch{RetentionDays: &value})
		requireAPIError(t, err, 400, "VALIDATION_ERROR")
	}
	_, err = svc.UpdateSettings(ctx, SettingsPatch{})
	requireAPIError(t, err, 400, "VALIDATION_ERROR")
	// Settings remain unchanged after invalid updates.
	settings, _ = svc.Settings(ctx)
	if settings.RetentionDays != 7 || !settings.CaptureDomains {
		t.Fatalf("invalid updates mutated settings: %+v", settings)
	}

	disable := false
	updated, err = svc.UpdateSettings(ctx, SettingsPatch{CaptureDomains: &disable})
	if err != nil {
		t.Fatalf("disable capture: %v", err)
	}
	if updated.CaptureDomains || updated.RetentionDays != 7 {
		t.Fatalf("unexpected settings after capture off: %+v", updated)
	}
	hidden := makeFlow(now.UnixMilli() - 30_000)
	hidden.Domain = strPtr("secret.example")
	hidden.RiskReason = strPtr("访问 secret.example 被策略拦截")
	insertFlows(t, svc, hidden)
	page, err := svc.QueryFlows(ctx, FlowQuery{Q: "策略拦截", Range: Range1h})
	if err != nil {
		t.Fatalf("query hidden: %v", err)
	}
	if len(page.Items) != 1 {
		t.Fatalf("expected hidden flow to remain searchable by non-domain fields: %+v", page)
	}
	if page.Items[0].Domain != nil {
		t.Errorf("domain was not stripped: %v", *page.Items[0].Domain)
	}
	if page.Items[0].RiskReason == nil || *page.Items[0].RiskReason != "访问 [域名已隐藏] 被策略拦截" {
		t.Errorf("risk reason not redacted: %v", page.Items[0].RiskReason)
	}
	// Searching the stripped domain must not find the record anymore.
	byDomain, _ := svc.QueryFlows(ctx, FlowQuery{Q: "secret.example", Range: Range1h})
	if byDomain.Total != 0 {
		t.Errorf("stripped domain still searchable: %+v", byDomain)
	}

	enable := true
	updated, err = svc.UpdateSettings(ctx, SettingsPatch{CaptureDomains: &enable})
	if err != nil || !updated.CaptureDomains {
		t.Fatalf("re-enable capture: %+v %v", updated, err)
	}
	visible := makeFlow(now.UnixMilli() - 20_000)
	visible.Domain = strPtr("visible.example")
	visible.RiskReason = strPtr("访问 visible.example")
	insertFlows(t, svc, visible)
	page, _ = svc.QueryFlows(ctx, FlowQuery{Q: "visible.example", Range: Range1h})
	if page.Total != 1 || page.Items[0].Domain == nil || *page.Items[0].Domain != "visible.example" {
		t.Errorf("domain capture not restored: %+v", page)
	}
}

func TestSettingsCollectorDisabledEncodesNullPort(t *testing.T) {
	svc, _, _ := newTestService(t, Config{})
	settings, err := svc.Settings(context.Background())
	if err != nil {
		t.Fatalf("settings: %v", err)
	}
	if settings.Collector.Netflow.Enabled || settings.Collector.Netflow.Port != nil || settings.Collector.HTTPIngestEnabled {
		t.Fatalf("unexpected disabled collector status: %+v", settings.Collector)
	}
	raw, _ := json.Marshal(settings)
	if !strings.Contains(string(raw), `"collector":{"netflow":{"enabled":false,"port":null},"httpIngestEnabled":false}`) {
		t.Fatalf("unexpected JSON: %s", raw)
	}
}

func TestInsertFlowsTruncatesAndClamps(t *testing.T) {
	svc, _, now := newTestService(t, Config{})
	flow := makeFlow(now.UnixMilli() - 1000)
	flow.ClientName = strings.Repeat("名", 130)
	flow.App = strings.Repeat("应", 90)
	flow.Category = strings.Repeat("类", 50)
	flow.UploadBytes = -5
	flow.DownloadBytes = -1
	flow.Packets = -9
	flow.DurationMs = -4
	flow.ClientID = nil
	flow.Domain = nil
	flow.RiskReason = nil
	flow.Rule = nil
	flow.Country = nil
	flow.ASN = nil
	insertFlows(t, svc, flow)
	page, err := svc.QueryFlows(context.Background(), FlowQuery{Range: Range1h})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("query: %v %v", page, err)
	}
	got := page.Items[0]
	if len([]rune(got.ClientName)) != 120 || len([]rune(got.App)) != 80 || len([]rune(got.Category)) != 40 {
		t.Errorf("column truncation wrong: %d/%d/%d", len([]rune(got.ClientName)), len([]rune(got.App)), len([]rune(got.Category)))
	}
	if got.UploadBytes != 0 || got.DownloadBytes != 0 || got.Packets != 0 || got.DurationMs != 0 {
		t.Errorf("negative counters must clamp to zero: %+v", got)
	}
	if got.ClientID != nil || got.Domain != nil || got.RiskReason != nil || got.Rule != nil || got.Country != nil || got.ASN != nil {
		t.Errorf("expected nil optional columns: %+v", got)
	}
}

func TestInsightsAggregations(t *testing.T) {
	svc, _, now := newTestService(t, Config{})
	nowMs := now.UnixMilli()

	a := makeFlow(nowMs - 10*60_000)
	a.App = "Bilibili"
	a.Category = "影音娱乐"
	a.Domain = strPtr("www.bilibili.com")
	a.UploadBytes, a.DownloadBytes = 1000, 2000

	b := makeFlow(nowMs - 20*60_000)
	b.ClientID, b.ClientName, b.SrcIP = strPtr("iot-gw"), "IoT 环境网关", "10.20.30.18"
	b.App, b.Category, b.Domain = "未知 TLS 隧道", "可疑流量", strPtr("nx-sync.example")
	b.Risk, b.Action = RiskCritical, ActionBlock
	b.UploadBytes, b.DownloadBytes = 4000, 6000

	c := makeFlow(nowMs - 2*60*60_000)
	c.ClientID, c.ClientName, c.SrcIP = strPtr("dev-zhou"), "周工的 ThinkPad", "10.10.10.72"
	c.App, c.Category, c.Domain = "飞书", "办公协作", strPtr("open.feishu.cn")
	c.Risk = RiskMedium
	c.UploadBytes, c.DownloadBytes = 500, 500

	d := makeFlow(nowMs - 5*60*60_000)
	d.App, d.Category, d.Domain = "GitHub", "网页浏览", strPtr("github.com")
	d.Risk, d.Action = RiskHigh, ActionReject
	d.UploadBytes, d.DownloadBytes = 7000, 1000

	e := makeFlow(nowMs - 30*60*60_000)
	e.App, e.Category, e.Domain = "系统更新", "系统服务", strPtr("updates.example.net")
	e.Risk, e.Action = RiskHigh, ActionBlock
	e.UploadBytes, e.DownloadBytes = 999_999, 999_999

	f := makeFlow(nowMs - 2*60_000)
	f.ClientID, f.ClientName, f.SrcIP = strPtr("iot-gw"), "IoT 环境网关", "10.20.30.18"
	f.App, f.Category, f.Domain = "DNS 隧道", "可疑流量", strPtr("t.untrusted.example")
	f.Risk = RiskHigh
	f.UploadBytes, f.DownloadBytes = 300, 800

	g := makeFlow(nowMs - 10_000)
	g.App, g.Category, g.Domain = "最近流量", "网页浏览", strPtr("recent.example")
	g.UploadBytes, g.DownloadBytes = 1500, 2500

	insertFlows(t, svc, a, b, c, d, e, f, g)
	ctx := context.Background()

	got, err := svc.Insights(ctx, Range24h)
	if err != nil {
		t.Fatalf("insights: %v", err)
	}
	if got.Range != Range24h {
		t.Errorf("range=%s", got.Range)
	}
	wantTotals := InsightTotals{Sessions: 6, BytesUp: 14300, BytesDown: 12800, Blocked: 2, HighRisk: 3}
	if got.Totals != wantTotals {
		t.Errorf("totals=%+v, want %+v", got.Totals, wantTotals)
	}
	wantCategories := []CategoryInsight{
		{Name: "网页浏览", Bytes: 12000, Sessions: 2},
		{Name: "可疑流量", Bytes: 11100, Sessions: 2},
		{Name: "影音娱乐", Bytes: 3000, Sessions: 1},
		{Name: "办公协作", Bytes: 1000, Sessions: 1},
	}
	if !reflect.DeepEqual(got.Categories, wantCategories) {
		t.Errorf("categories=%+v, want %+v", got.Categories, wantCategories)
	}
	wantApps := []AppInsight{
		{Name: "未知 TLS 隧道", Category: "可疑流量", Bytes: 10000, Sessions: 1},
		{Name: "GitHub", Category: "网页浏览", Bytes: 8000, Sessions: 1},
		{Name: "最近流量", Category: "网页浏览", Bytes: 4000, Sessions: 1},
		{Name: "Bilibili", Category: "影音娱乐", Bytes: 3000, Sessions: 1},
		{Name: "DNS 隧道", Category: "可疑流量", Bytes: 1100, Sessions: 1},
		{Name: "飞书", Category: "办公协作", Bytes: 1000, Sessions: 1},
	}
	if !reflect.DeepEqual(got.Apps, wantApps) {
		t.Errorf("apps=%+v, want %+v", got.Apps, wantApps)
	}
	wantDomains := []DomainInsight{
		{Domain: "nx-sync.example", Category: "可疑流量", Bytes: 10000, Sessions: 1},
		{Domain: "github.com", Category: "网页浏览", Bytes: 8000, Sessions: 1},
		{Domain: "recent.example", Category: "网页浏览", Bytes: 4000, Sessions: 1},
		{Domain: "www.bilibili.com", Category: "影音娱乐", Bytes: 3000, Sessions: 1},
		{Domain: "t.untrusted.example", Category: "可疑流量", Bytes: 1100, Sessions: 1},
		{Domain: "open.feishu.cn", Category: "办公协作", Bytes: 1000, Sessions: 1},
	}
	if !reflect.DeepEqual(got.TopDomains, wantDomains) {
		t.Errorf("topDomains=%+v, want %+v", got.TopDomains, wantDomains)
	}
	if len(got.TopClients) != 3 {
		t.Fatalf("topClients=%+v", got.TopClients)
	}
	first := got.TopClients[0]
	if first.ClientID == nil || *first.ClientID != "dev-lin-mbp" || first.Name != "林晓的 MacBook Pro" || first.IP != "10.10.10.36" ||
		first.BytesUp != 9500 || first.BytesDown != 5500 || first.Sessions != 3 {
		t.Errorf("top client 0 wrong: %+v", first)
	}
	second := got.TopClients[1]
	if second.ClientID == nil || *second.ClientID != "iot-gw" || second.BytesUp != 4300 || second.BytesDown != 6800 || second.Sessions != 2 {
		t.Errorf("top client 1 wrong: %+v", second)
	}
	third := got.TopClients[2]
	if third.ClientID == nil || *third.ClientID != "dev-zhou" || third.BytesUp != 500 || third.BytesDown != 500 || third.Sessions != 1 {
		t.Errorf("top client 2 wrong: %+v", third)
	}

	oneHour, err := svc.Insights(ctx, Range1h)
	if err != nil {
		t.Fatalf("insights 1h: %v", err)
	}
	wantHour := InsightTotals{Sessions: 4, BytesUp: 6800, BytesDown: 11300, Blocked: 1, HighRisk: 2}
	if oneHour.Totals != wantHour {
		t.Errorf("1h totals=%+v, want %+v", oneHour.Totals, wantHour)
	}
	if oneHour.Range != Range1h {
		t.Errorf("1h range=%s", oneHour.Range)
	}
	fallback, err := svc.Insights(ctx, "invalid-range")
	if err != nil || fallback.Range != Range3h {
		t.Errorf("invalid range should fall back to 3h: %+v %v", fallback, err)
	}
}

func TestInsightsHandlesHostileCategoryNamesWithoutCorruption(t *testing.T) {
	svc, _, now := newTestService(t, Config{})
	ctx := context.Background()
	categories := []string{"constructor", "__proto__", "toString", "hasOwnProperty", "valueOf", "prototype"}
	flows := make([]FlowInsert, 0, len(categories))
	for i, category := range categories {
		flow := makeFlow(now.UnixMilli() - int64(i+1)*1000)
		flow.App = "E2E-App-" + category
		flow.Category = category
		flow.Domain = strPtr("proto-" + category + ".example")
		flow.UploadBytes = int64(100 * (i + 1))
		flow.DownloadBytes = int64(250_000 + i)
		flows = append(flows, flow)
	}
	insertFlows(t, svc, flows...)
	insights, err := svc.Insights(ctx, Range1h)
	if err != nil {
		t.Fatalf("insights: %v", err)
	}
	if insights.Totals.Sessions != int64(len(categories)) {
		t.Fatalf("sessions=%d, want %d", insights.Totals.Sessions, len(categories))
	}
	seen := map[string]bool{}
	for _, item := range insights.Categories {
		seen[item.Name] = true
		if item.Sessions != 1 {
			t.Errorf("category %q sessions=%d", item.Name, item.Sessions)
		}
	}
	for _, category := range categories {
		if !seen[category] {
			t.Errorf("category %q missing from insights: %+v", category, insights.Categories)
		}
	}
	apps := map[string]string{}
	for _, item := range insights.Apps {
		apps[item.Name] = item.Category
	}
	for _, category := range categories {
		if apps["E2E-App-"+category] != category {
			t.Errorf("app category mismatch for %q: %+v", category, insights.Apps)
		}
	}
	// JSON round-trip must keep hostile keys as plain data.
	raw, err := json.Marshal(insights)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var round map[string]any
	if err := json.Unmarshal(raw, &round); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	page, err := svc.QueryFlows(ctx, FlowQuery{Q: "__proto__", Range: Range1h})
	if err != nil || page.Total != 1 || page.Items[0].Category != "__proto__" {
		t.Errorf("hostile search failed: %+v %v", page, err)
	}
}

func TestTrafficSeriesAndRecentActivity(t *testing.T) {
	svc, _, now := newTestService(t, Config{})
	nowMs := now.UnixMilli()
	flowOld := makeFlow(nowMs - 120_000)
	flowOld.UploadBytes, flowOld.DownloadBytes = 1_000_000, 2_000_000
	flowRecent := makeFlow(nowMs - 30_000)
	flowRecent.UploadBytes, flowRecent.DownloadBytes = 60_000_000, 12_000_000
	flowRecent.SrcIP = "10.10.10.99"
	flowOlder := makeFlow(nowMs - 10*60_000)
	flowOlder.SrcIP = "10.10.10.77"
	insertFlows(t, svc, flowOld, flowRecent, flowOlder)
	ctx := context.Background()

	series, err := svc.TrafficSeries(ctx, Range1h)
	if err != nil {
		t.Fatalf("traffic: %v", err)
	}
	if len(series.Series) != 30 {
		t.Fatalf("1h buckets=%d, want 30", len(series.Series))
	}
	width := int64(120_000)
	start := nowMs - msHour
	last := series.Series[29]
	wantT := start + int64(29.5*float64(width))
	if last.T != wantT {
		t.Errorf("last bucket t=%d, want %d", last.T, wantT)
	}
	if last.Up != 4.07 || last.Down != 0.93 {
		t.Errorf("last bucket up/down=%v/%v, want 4.07/0.93", last.Up, last.Down)
	}
	for i := 0; i < 29; i++ {
		if series.Series[i].Up != 0 || series.Series[i].Down != 0 {
			t.Errorf("bucket %d should be empty: %+v", i, series.Series[i])
		}
	}
	if series.Up != 8 || series.Down != 1.6 {
		t.Errorf("recent rate up/down=%v/%v, want 8/1.6", series.Up, series.Down)
	}

	daySeries, err := svc.TrafficSeries(ctx, Range24h)
	if err != nil {
		t.Fatalf("traffic 24h: %v", err)
	}
	if len(daySeries.Series) != 24 {
		t.Fatalf("24h buckets=%d, want 24", len(daySeries.Series))
	}
	// Both recent flows fall in the last 1h bucket: bytes over 3600s.
	lastDay := daySeries.Series[23]
	wantUp := round2(float64(61_000_000) * 8 / 3600 / 1_000_000)
	wantDown := round2(float64(14_000_000) * 8 / 3600 / 1_000_000)
	if lastDay.Up != wantUp || lastDay.Down != wantDown {
		t.Errorf("24h last bucket up/down=%v/%v, want %v/%v", lastDay.Up, lastDay.Down, wantUp, wantDown)
	}
	other, _ := svc.TrafficSeries(ctx, "anything-else")
	if len(other.Series) != 24 {
		t.Errorf("non-1h range should default to 24h: %d", len(other.Series))
	}

	activity, err := svc.RecentActivity(ctx)
	if err != nil {
		t.Fatalf("activity: %v", err)
	}
	// Within 15 minutes: 10.10.10.36 (old+recent flows), 10.10.10.99 (recent), 10.10.10.77 (10m old) = 3.
	// Within 5 minutes: flowRecent and flowOld (-2m) = 2 sessions.
	if activity.ActiveClients != 3 || activity.ActiveSessions != 2 {
		t.Errorf("activity=%+v, want 3 clients / 2 sessions", activity)
	}
}

func TestTrafficSeriesEmptyIsZeroed(t *testing.T) {
	svc, _, _ := newTestService(t, Config{})
	series, err := svc.TrafficSeries(context.Background(), Range1h)
	if err != nil {
		t.Fatalf("traffic: %v", err)
	}
	if len(series.Series) != 30 || series.Up != 0 || series.Down != 0 {
		t.Fatalf("unexpected empty series: %+v", series)
	}
	for _, point := range series.Series {
		if point.Up != 0 || point.Down != 0 || point.T == 0 {
			t.Errorf("unexpected zero point: %+v", point)
		}
	}
	activity, err := svc.RecentActivity(context.Background())
	if err != nil || activity.ActiveClients != 0 || activity.ActiveSessions != 0 {
		t.Errorf("unexpected empty activity: %+v %v", activity, err)
	}
}

func TestDemoSeedMatchesNodeReference(t *testing.T) {
	now := int64(1750000000000)
	flows := GenerateSeedFlows(DemoClients(), now, 3)
	if len(flows) != 9 {
		t.Fatalf("len=%d, want 9 (3 generated + 6 anchors)", len(flows))
	}
	// Expected values produced by the Node implementation (server/demo/flows.ts)
	// with the same clock and seed; guards the bit-exact port of mulberry32.
	wantGenerated := []FlowInsert{
		{
			Ts: 1749967601899, ClientID: strPtr("dev-lin-mbp"), ClientName: "林晓的 MacBook Pro", SrcIP: "10.10.10.36", SrcPort: 34049,
			DstIP: "198.51.100.59", DstPort: 443, Protocol: "TCP", Domain: strPtr("www.alipan.com"), App: "阿里云盘", Category: "云盘备份",
			UploadBytes: 15146580, DownloadBytes: 20803402, Packets: 30466, DurationMs: 405015, Action: "allow", Risk: "low",
			RiskReason: nil, Rule: strPtr("FORWARD-10"), Country: strPtr("中国"), ASN: strPtr("AS64502 EXAMPLE-CLOUD"),
		},
		{
			Ts: 1749939024765, ClientID: strPtr("printer-01"), ClientName: "行政打印机", SrcIP: "10.10.10.31", SrcPort: 44818,
			DstIP: "198.51.100.101", DstPort: 443, Protocol: "TCP", Domain: strPtr("www.bilibili.com"), App: "Bilibili", Category: "影音娱乐",
			UploadBytes: 930610, DownloadBytes: 34183693, Packets: 29758, DurationMs: 3101378, Action: "allow", Risk: "low",
			RiskReason: nil, Rule: strPtr("FORWARD-10"), Country: strPtr("中国"), ASN: strPtr("AS64501 EXAMPLE-CDN"),
		},
		{
			Ts: 1749939306916, ClientID: strPtr("tablet-meeting"), ClientName: "会议室 iPad", SrcIP: "10.10.10.126", SrcPort: 38450,
			DstIP: "198.51.100.49", DstPort: 443, Protocol: "TCP", Domain: strPtr("open.feishu.cn"), App: "飞书", Category: "办公协作",
			UploadBytes: 1251636, DownloadBytes: 2578877, Packets: 3246, DurationMs: 598543, Action: "allow", Risk: "low",
			RiskReason: nil, Rule: strPtr("FORWARD-10"), Country: strPtr("中国"), ASN: strPtr("AS64502 EXAMPLE-CLOUD"),
		},
	}
	for i, want := range wantGenerated {
		if !reflect.DeepEqual(flows[i], want) {
			t.Errorf("generated flow %d differs from Node reference:\n got %+v\nwant %+v", i, flows[i], want)
		}
	}

	anchors := []struct {
		ts       int64
		domain   string
		app      string
		risk     string
		action   string
		clientID string
		rule     string
	}{
		{now - 4*60_000, "nx-sync.example", "未知 TLS 隧道", RiskCritical, ActionBlock, "lab-01", "FORWARD-50"},
		{now - 4*60_000 - 45_000, "nx-sync.example", "未知 TLS 隧道", RiskCritical, ActionBlock, "lab-01", "FORWARD-50"},
		{now - 5*60_000, "nx-sync.example", "未知 TLS 隧道", RiskCritical, ActionBlock, "lab-01", "FORWARD-50"},
		{now - 34*60_000, "pool.example", "矿池协议", RiskHigh, ActionBlock, "iot-gw", "威胁情报 · 矿池"},
		{now - 52*60_000, "t.untrusted.example", "DNS 隧道", RiskHigh, ActionAllow, "iot-gw", "审计引擎 · DNS 异常"},
		{now - 125*60_000, "backup.example", "对象存储上传", RiskMedium, ActionAllow, "nas-finance", "审计引擎 · 流量基线"},
	}
	for i, want := range anchors {
		got := flows[3+i]
		if got.Ts != want.ts || got.Domain == nil || *got.Domain != want.domain || got.App != want.app ||
			got.Risk != want.risk || got.Action != want.action || got.Rule == nil || *got.Rule != want.rule ||
			got.ClientID == nil || *got.ClientID != want.clientID || got.RiskReason == nil {
			t.Errorf("anchor %d mismatch: got %+v, want %+v", i, got, want)
		}
	}
	// Third anchor from the Node reference, checked field by field.
	firstAnchor := flows[3]
	if firstAnchor.SrcPort != 45224 || firstAnchor.DstPort != 443 || firstAnchor.UploadBytes != 3097 ||
		firstAnchor.DownloadBytes != 4739 || firstAnchor.Packets != 7 || firstAnchor.DurationMs != 466 ||
		firstAnchor.Country == nil || *firstAnchor.Country != "荷兰" || firstAnchor.ASN == nil || *firstAnchor.ASN != "AS64512 EXAMPLE-NET" {
		t.Errorf("first anchor fields differ from Node reference: %+v", firstAnchor)
	}
}

func TestDemoSeedDeterministicAndValid(t *testing.T) {
	now := int64(1750000000000)
	a := GenerateSeedFlows(DemoClients(), now, 1400)
	b := GenerateSeedFlows(DemoClients(), now, 1400)
	if !reflect.DeepEqual(a, b) {
		t.Fatal("seed generation is not deterministic")
	}
	if len(a) != 1406 {
		t.Fatalf("len=%d, want 1406", len(a))
	}
	riskSet := map[string]bool{RiskLow: true, RiskMedium: true, RiskHigh: true, RiskCritical: true}
	actionSet := map[string]bool{ActionAllow: true, ActionBlock: true, ActionReject: true}
	protocolSet := map[string]bool{ProtocolTCP: true, ProtocolUDP: true, ProtocolICMP: true, ProtocolOther: true}
	recentSync := 0
	for i, flow := range a {
		if flow.Ts > now || flow.Ts < now-msDay {
			t.Errorf("flow %d timestamp %d out of 24h window", i, flow.Ts)
		}
		if flow.ClientID == nil || *flow.ClientID == "" || flow.ClientName == "" || flow.SrcIP == "" || flow.DstIP == "" {
			t.Errorf("flow %d missing identity fields: %+v", i, flow)
		}
		if !riskSet[flow.Risk] || !actionSet[flow.Action] || !protocolSet[flow.Protocol] {
			t.Errorf("flow %d has invalid enums: %+v", i, flow)
		}
		if flow.UploadBytes < 0 || flow.DownloadBytes < 0 || flow.Packets < 2 || flow.DurationMs < 1 || flow.SrcPort < 1 || flow.DstPort < 1 {
			t.Errorf("flow %d has invalid numeric fields: %+v", i, flow)
		}
		if flow.App == "" || flow.Category == "" || flow.Rule == nil {
			t.Errorf("flow %d missing classification: %+v", i, flow)
		}
		if flow.Domain != nil && *flow.Domain == "nx-sync.example" && flow.Ts >= now-6*60_000 {
			recentSync++
		}
	}
	if recentSync != 3 {
		t.Errorf("recent nx-sync anchors=%d, want 3", recentSync)
	}
	// Empty client list falls back to the built-in demo clients.
	fallback := GenerateSeedFlows(nil, now, 1)
	if len(fallback) != 7 || fallback[0].ClientID == nil {
		t.Errorf("nil clients should use demo clients: len=%d", len(fallback))
	}
}

func TestGenerateLiveFlow(t *testing.T) {
	now := int64(1750000000000)
	one := GenerateLiveFlow(DemoClients(), now, mulberry32(42))
	two := GenerateLiveFlow(DemoClients(), now, mulberry32(42))
	if !reflect.DeepEqual(one, two) {
		t.Errorf("live generation with same seed differs:\n%+v\n%+v", one, two)
	}
	if one.Ts != now || one.ClientID == nil || one.App == "" || one.Category == "" || one.Risk == "" || one.Action == "" {
		t.Errorf("live flow invalid: %+v", one)
	}
	for i := 0; i < 50; i++ {
		flow := GenerateLiveFlow(nil, now, nil)
		if flow.Ts != now || flow.ClientID == nil || flow.SrcIP == "" || flow.DstIP == "" || flow.App == "" || flow.Category == "" {
			t.Fatalf("random live flow invalid: %+v", flow)
		}
	}
}

func TestStartSeedsDemoFlowsOnceAndSkipsLive(t *testing.T) {
	ctx := context.Background()
	cfg := Config{Mode: "demo", DemoSeedFlows: true}
	svc, db, _ := newTestService(t, cfg)
	if err := svc.Start(ctx); err != nil {
		t.Fatalf("start: %v", err)
	}
	count, err := svc.CountFlows(ctx)
	if err != nil || count != 1406 {
		t.Fatalf("after start count=%d err=%v, want 1406", count, err)
	}
	if err := svc.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	// A second start against the same database sees recent flows and skips seeding.
	second := New(db, cfg)
	second.now = svc.now
	if err := second.Start(ctx); err != nil {
		t.Fatalf("second start: %v", err)
	}
	count, _ = second.CountFlows(ctx)
	if count != 1406 {
		t.Errorf("restart reseeded flows: count=%d, want 1406", count)
	}
	if err := second.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}

	liveCfg := Config{Mode: "live", DemoSeedFlows: true}
	live, _, _ := newTestService(t, liveCfg)
	if err := live.Start(ctx); err != nil {
		t.Fatalf("live start: %v", err)
	}
	defer func() { _ = live.Close() }()
	liveCount, _ := live.CountFlows(ctx)
	if liveCount != 0 {
		t.Errorf("live mode must not seed demo flows: count=%d", liveCount)
	}
}
