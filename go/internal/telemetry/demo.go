package telemetry

import (
	"fmt"
	"math"
	"math/rand/v2"
	"strings"
)

const (
	kb = 1024.0
	mb = 1024.0 * 1024.0
)

// DemoClient is the subset of client state needed to synthesize demo flows.
type DemoClient struct {
	ID   string
	Name string
	IP   string
}

// DemoClients mirrors the seeded clients in server/demo/clients.ts.
func DemoClients() []DemoClient {
	return []DemoClient{
		{ID: "dev-lin-mbp", Name: "林晓的 MacBook Pro", IP: "10.10.10.36"},
		{ID: "dev-designer", Name: "设计部 iMac", IP: "10.10.10.58"},
		{ID: "nas-finance", Name: "财务部 NAS", IP: "10.10.10.20"},
		{ID: "tv-meeting", Name: "会议室 Apple TV", IP: "10.10.10.114"},
		{ID: "printer-01", Name: "行政打印机", IP: "10.10.10.31"},
		{ID: "cam-03", Name: "物业摄像头-03", IP: "172.16.30.23"},
		{ID: "guest-iphone", Name: "访客 iPhone 15", IP: "10.20.30.57"},
		{ID: "iot-gw", Name: "IoT 环境网关", IP: "10.20.30.18"},
		{ID: "dev-zhou", Name: "周工的 ThinkPad", IP: "10.10.10.72"},
		{ID: "guest-android", Name: "访客 Android", IP: "10.20.30.61"},
		{ID: "lab-01", Name: "研发测试机", IP: "10.10.10.88"},
		{ID: "tablet-meeting", Name: "会议室 iPad", IP: "10.10.10.126"},
		{ID: "kindle-lobby", Name: "前台 Kindle", IP: "10.20.30.44"},
		{ID: "scanner-wh", Name: "仓库扫码终端", IP: "10.10.10.47"},
	}
}

var clientWeights = map[string]float64{
	"dev-lin-mbp":    12,
	"dev-designer":   10,
	"nas-finance":    5,
	"tv-meeting":     6,
	"printer-01":     1,
	"cam-03":         2,
	"guest-iphone":   7,
	"iot-gw":         4,
	"dev-zhou":       9,
	"guest-android":  4,
	"lab-01":         6,
	"tablet-meeting": 4,
}

type demoTemplate struct {
	App              string
	Category         string
	Domain           string
	Domains          []string
	Protocol         string
	Port             int
	Weight           float64
	UpMin, UpMax     float64
	DownMin, DownMax float64
	DurMin, DurMax   float64
	Risk             string
	Action           string
	Reason           string
	Rule             string
	DstIP            string
	Country          string
	ASN              string
	ClientID         string
	RandomDstPort    bool
}

var demoTemplates = []demoTemplate{
	{
		App: "腾讯会议", Category: "视频会议", Domain: "meeting.tencent.com", Protocol: ProtocolTCP, Port: 443, Weight: 18,
		UpMin: 1.5 * mb, UpMax: 8 * mb, DownMin: 8 * mb, DownMax: 45 * mb, DurMin: 300_000, DurMax: 3_600_000,
		Country: "中国", ASN: "AS64500 EXAMPLE-TELECOM",
	},
	{
		App: "Bilibili", Category: "影音娱乐", Domain: "www.bilibili.com", Protocol: ProtocolTCP, Port: 443, Weight: 16,
		UpMin: 0.2 * mb, UpMax: 1.5 * mb, DownMin: 20 * mb, DownMax: 180 * mb, DurMin: 180_000, DurMax: 5_400_000,
		Country: "中国", ASN: "AS64501 EXAMPLE-CDN",
	},
	{
		App: "飞书", Category: "办公协作", Domain: "open.feishu.cn", Protocol: ProtocolTCP, Port: 443, Weight: 12,
		UpMin: 0.3 * mb, UpMax: 3 * mb, DownMin: 1 * mb, DownMax: 18 * mb, DurMin: 60_000, DurMax: 1_800_000,
		Country: "中国", ASN: "AS64502 EXAMPLE-CLOUD",
	},
	{
		App: "GitHub", Category: "办公协作", Domain: "github.com", Protocol: ProtocolTCP, Port: 443, Weight: 8,
		UpMin: 0.1 * mb, UpMax: 2 * mb, DownMin: 0.5 * mb, DownMax: 20 * mb, DurMin: 10_000, DurMax: 600_000,
		Country: "日本", ASN: "AS64503 EXAMPLE-HOSTING",
	},
	{
		App: "iCloud", Category: "云盘备份", Domain: "gateway.icloud.com", Protocol: ProtocolTCP, Port: 443, Weight: 8,
		UpMin: 1 * mb, UpMax: 20 * mb, DownMin: 2 * mb, DownMax: 40 * mb, DurMin: 30_000, DurMax: 900_000,
		Country: "新加坡", ASN: "AS64504 EXAMPLE-STORAGE",
	},
	{
		App: "Microsoft 365", Category: "办公协作", Domain: "outlook.office.com", Protocol: ProtocolTCP, Port: 443, Weight: 7,
		UpMin: 0.3 * mb, UpMax: 4 * mb, DownMin: 1 * mb, DownMax: 25 * mb, DurMin: 20_000, DurMax: 1_200_000,
		Country: "新加坡", ASN: "AS64505 EXAMPLE-CLOUD",
	},
	{
		App: "阿里云盘", Category: "云盘备份", Domain: "www.alipan.com", Protocol: ProtocolTCP, Port: 443, Weight: 6,
		UpMin: 2 * mb, UpMax: 30 * mb, DownMin: 5 * mb, DownMax: 60 * mb, DurMin: 60_000, DurMax: 1_800_000,
		Country: "中国", ASN: "AS64502 EXAMPLE-CLOUD",
	},
	{
		App: "HTTPS 浏览", Category: "网页浏览", Domain: "www.example.org", Protocol: ProtocolTCP, Port: 443, Weight: 14,
		UpMin: 0.05 * mb, UpMax: 0.8 * mb, DownMin: 0.3 * mb, DownMax: 8 * mb, DurMin: 2_000, DurMax: 180_000,
		Country: "中国", ASN: "AS64501 EXAMPLE-CDN",
	},
	{
		App: "DNS 查询", Category: "网络基础", Protocol: ProtocolUDP, Port: 53, Weight: 10,
		UpMin: 80, UpMax: 420, DownMin: 140, DownMax: 1_600, DurMin: 4, DurMax: 280,
		Domains: []string{"www.baidu.com", "github.com", "open.feishu.cn", "www.bilibili.com", "gateway.icloud.com", "www.example.org"},
		DstIP:   "10.10.10.1",
	},
	{
		App: "NTP 时间同步", Category: "网络基础", Domain: "ntp.aliyun.com", Protocol: ProtocolUDP, Port: 123, Weight: 3,
		UpMin: 90, UpMax: 300, DownMin: 90, DownMax: 300, DurMin: 18, DurMax: 120,
		Country: "中国", ASN: "AS64500 EXAMPLE-TELECOM",
	},
	{
		App: "SSH 管理", Category: "网络基础", Protocol: ProtocolTCP, Port: 22, Weight: 2,
		UpMin: 2 * kb, UpMax: 200 * kb, DownMin: 5 * kb, DownMax: 1 * mb, DurMin: 1_000, DurMax: 300_000,
		DstIP: "10.10.10.5",
	},
	{
		App: "系统更新", Category: "系统服务", Domain: "updates.example.net", Protocol: ProtocolTCP, Port: 443, Weight: 4,
		UpMin: 0.1 * mb, UpMax: 1 * mb, DownMin: 10 * mb, DownMax: 100 * mb, DurMin: 30_000, DurMax: 600_000,
		Country: "日本", ASN: "AS64503 EXAMPLE-HOSTING",
	},
	{
		App: "未知 TLS", Category: "网页浏览", Protocol: ProtocolTCP, Port: 8443, Weight: 3,
		UpMin: 0.2 * mb, UpMax: 2 * mb, DownMin: 1 * mb, DownMax: 12 * mb, DurMin: 5_000, DurMax: 240_000,
		Country: "美国", ASN: "AS64506 EXAMPLE-EDGE",
	},
	{
		App: "未知 TLS 隧道", Category: "可疑流量", Domain: "nx-sync.example", Protocol: ProtocolTCP, Port: 443, Weight: 2.4,
		UpMin: 2 * kb, UpMax: 8 * kb, DownMin: 1 * kb, DownMax: 5 * kb, DurMin: 300, DurMax: 1_200,
		Risk: RiskCritical, Action: ActionBlock, Reason: "目标域名命中威胁情报，且呈现周期性 Beacon 特征", Rule: "FORWARD-50",
		DstIP: "203.0.113.184", Country: "荷兰", ASN: "AS64512 EXAMPLE-NET", ClientID: "lab-01",
	},
	{
		App: "矿池协议", Category: "可疑流量", Domain: "pool.example", Protocol: ProtocolTCP, Port: 3333, Weight: 1.2,
		UpMin: 1 * kb, UpMax: 4 * kb, DownMin: 1 * kb, DownMax: 4 * kb, DurMin: 500, DurMax: 4_000,
		Risk: RiskHigh, Action: ActionBlock, Reason: "目标域名命中威胁情报（矿池）", Rule: "威胁情报 · 矿池",
		DstIP: "203.0.113.219", Country: "德国", ASN: "AS64513 EXAMPLE-HOST", ClientID: "iot-gw",
	},
	{
		App: "DNS 隧道", Category: "可疑流量", Domain: "t.untrusted.example", Protocol: ProtocolUDP, Port: 53, Weight: 1.4,
		UpMin: 220, UpMax: 900, DownMin: 160, DownMax: 640, DurMin: 20, DurMax: 600,
		Risk: RiskHigh, Action: ActionAllow, Reason: "高熵长子域名查询，疑似 DNS 隧道", Rule: "审计引擎 · DNS 异常",
		DstIP: "10.10.10.1", ClientID: "iot-gw",
	},
	{
		App: "端口扫描", Category: "可疑流量", Protocol: ProtocolTCP, Port: 445, Weight: 1.2,
		UpMin: 60, UpMax: 180, DownMin: 0, DownMax: 120, DurMin: 1, DurMax: 30,
		Risk: RiskHigh, Action: ActionBlock, Reason: "短时间探测多个端口，疑似横向扫描", Rule: "FORWARD-30",
		DstIP: "10.10.10.20", ClientID: "guest-iphone", RandomDstPort: true,
	},
	{
		App: "对象存储上传", Category: "云盘备份", Domain: "backup.example", Protocol: ProtocolTCP, Port: 443, Weight: 1.0,
		UpMin: 80 * mb, UpMax: 600 * mb, DownMin: 1 * mb, DownMax: 10 * mb, DurMin: 300_000, DurMax: 1_800_000,
		Risk: RiskMedium, Action: ActionAllow, Reason: "非工作时段大流量上传，超出终端历史基线", Rule: "审计引擎 · 流量基线",
		DstIP: "203.0.113.200", Country: "新加坡", ASN: "AS64514 EXAMPLE-CLOUD", ClientID: "nas-finance",
	},
	{
		App: "SMB 文件共享", Category: "网络基础", Protocol: ProtocolTCP, Port: 445, Weight: 1.2,
		UpMin: 200, UpMax: 4 * kb, DownMin: 0, DownMax: 2 * kb, DurMin: 20, DurMax: 2_000,
		Risk: RiskMedium, Action: ActionBlock, Reason: "访客网访问办公网敏感端口", Rule: "FORWARD-30",
		DstIP: "10.10.10.20", ClientID: "guest-android",
	},
}

// mulberry32 is a bit-exact port of the PRNG in server/demo/flows.ts so seeded
// demo traffic is reproducible across runtimes.
func mulberry32(seed uint32) func() float64 {
	a := seed
	return func() float64 {
		a += 0x6d2b79f5
		t := a
		t = (t ^ (t >> 15)) * (t | 1)
		t ^= t + (t^(t>>7))*(t|61)
		return float64(t^(t>>14)) / 4294967296.0
	}
}

func pickWeightedTemplate(randFn func() float64) demoTemplate {
	total := 0.0
	for _, item := range demoTemplates {
		total += item.Weight
	}
	roll := randFn() * total
	for _, item := range demoTemplates {
		roll -= item.Weight
		if roll <= 0 {
			return item
		}
	}
	return demoTemplates[len(demoTemplates)-1]
}

func pickWeightedClient(clients []DemoClient, randFn func() float64) DemoClient {
	candidates := make([]DemoClient, 0, len(clients))
	weights := make([]float64, 0, len(clients))
	total := 0.0
	for _, client := range clients {
		if weight, ok := clientWeights[client.ID]; ok {
			candidates = append(candidates, client)
			weights = append(weights, weight)
			total += weight
		}
	}
	if len(candidates) == 0 {
		if len(clients) == 0 {
			return DemoClient{}
		}
		return clients[int(randFn()*float64(len(clients)))%len(clients)]
	}
	roll := randFn() * total
	for i, client := range candidates {
		roll -= weights[i]
		if roll <= 0 {
			return client
		}
	}
	return candidates[len(candidates)-1]
}

func randInt(randFn func() float64, min, max float64) int64 {
	return int64(math.Floor(min + randFn()*(max-min+1)))
}

func stringPtr(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func buildFlow(template demoTemplate, clients []DemoClient, ts int64, randFn func() float64) FlowInsert {
	client := DemoClient{}
	if template.ClientID != "" {
		for _, candidate := range clients {
			if candidate.ID == template.ClientID {
				client = candidate
				break
			}
		}
	}
	if client.ID == "" {
		client = pickWeightedClient(clients, randFn)
	}
	uploadBytes := randInt(randFn, template.UpMin, template.UpMax)
	downloadBytes := randInt(randFn, template.DownMin, template.DownMax)
	var domain *string
	if len(template.Domains) > 0 {
		value := template.Domains[int(randInt(randFn, 0, float64(len(template.Domains)-1)))]
		domain = &value
	} else if template.Domain != "" {
		value := template.Domain
		domain = &value
	}
	dstIP := template.DstIP
	if dstIP == "" {
		if template.Country == "中国" {
			dstIP = fmt.Sprintf("198.51.100.%d", randInt(randFn, 20, 230))
		} else {
			dstIP = fmt.Sprintf("203.0.113.%d", randInt(randFn, 20, 230))
		}
	}
	dstPort := template.Port
	if template.RandomDstPort {
		dstPort = int(randInt(randFn, 1, 10_000))
	}
	packets := int64(math.Floor(float64(uploadBytes+downloadBytes)/1180 + 0.5))
	if packets < 2 {
		packets = 2
	}
	action := template.Action
	if action == "" {
		action = ActionAllow
	}
	risk := template.Risk
	if risk == "" {
		risk = RiskLow
	}
	rule := template.Rule
	if rule == "" {
		if strings.HasPrefix(client.IP, "10.20.30.") {
			rule = "FORWARD-20"
		} else {
			rule = "FORWARD-10"
		}
	}
	clientID := client.ID
	return FlowInsert{
		Ts:            ts,
		ClientID:      &clientID,
		ClientName:    client.Name,
		SrcIP:         client.IP,
		SrcPort:       int(randInt(randFn, 32_768, 60_999)),
		DstIP:         dstIP,
		DstPort:       dstPort,
		Protocol:      template.Protocol,
		Domain:        domain,
		App:           template.App,
		Category:      template.Category,
		UploadBytes:   uploadBytes,
		DownloadBytes: downloadBytes,
		Packets:       packets,
		DurationMs:    randInt(randFn, template.DurMin, template.DurMax),
		Action:        action,
		Risk:          risk,
		RiskReason:    stringPtr(template.Reason),
		Rule:          stringPtr(rule),
		Country:       stringPtr(template.Country),
		ASN:           stringPtr(template.ASN),
	}
}

// GenerateSeedFlows deterministically synthesizes demo flows spread across the
// last 24 hours plus recent anchors that guarantee the security story appears
// in the default views (nx-sync.example, pool.example, etc.).
func GenerateSeedFlows(clients []DemoClient, now int64, count int) []FlowInsert {
	if len(clients) == 0 {
		clients = DemoClients()
	}
	randFn := mulberry32(0x5a17c0de)
	flows := make([]FlowInsert, 0, count+6)
	for i := 0; i < count; i++ {
		template := pickWeightedTemplate(randFn)
		ts := now - int64(math.Floor(randFn()*float64(msDay)))
		flows = append(flows, buildFlow(template, clients, ts, randFn))
	}
	anchors := []struct {
		domain string
		ts     int64
	}{
		{"nx-sync.example", now - 4*60_000},
		{"nx-sync.example", now - 4*60_000 - 45_000},
		{"nx-sync.example", now - 5*60_000},
		{"pool.example", now - 34*60_000},
		{"t.untrusted.example", now - 52*60_000},
		{"backup.example", now - 125*60_000},
	}
	for _, anchor := range anchors {
		for _, template := range demoTemplates {
			if template.Domain == anchor.domain {
				flows = append(flows, buildFlow(template, clients, anchor.ts, randFn))
				break
			}
		}
	}
	return flows
}

// GenerateLiveFlow creates one simulated flow at the given timestamp. Pass nil
// for randFn to use the global math/rand/v2 source.
func GenerateLiveFlow(clients []DemoClient, now int64, randFn func() float64) FlowInsert {
	if len(clients) == 0 {
		clients = DemoClients()
	}
	if randFn == nil {
		randFn = rand.Float64
	}
	template := pickWeightedTemplate(randFn)
	return buildFlow(template, clients, now, randFn)
}
