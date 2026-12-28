package ops

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

const demoEpoch int64 = 1790000000000

func fixedClock(millis int64) func() time.Time {
	return func() time.Time { return time.UnixMilli(millis) }
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(data)
}

// TestDemoDiagnosticsMatchNodeGolden uses outputs captured from server/diagnostics.ts with Date.now frozen.
func TestDemoDiagnosticsMatchNodeGolden(t *testing.T) {
	runnerCalls := 0
	service := NewDiagnosticsService(DiagnosticsConfig{
		Mode:  ModeDemo,
		Clock: fixedClock(demoEpoch),
		Runner: CommandRunnerFunc(func(context.Context, string, []string, time.Duration) (CommandOutcome, error) {
			runnerCalls++
			return CommandOutcome{}, nil
		}),
	})
	cases := []struct {
		name string
		kind string
		body string
		want DiagnosticResult
	}{
		{
			name: "ping", kind: "ping", body: `{"host":"192.0.2.10","count":3}`,
			want: DiagnosticResult{
				Kind: DiagnosticPing, Target: "192.0.2.10", Mode: ModeDemo, Source: "demo-simulator", Simulated: true, OK: true,
				StartedAt: demoEpoch, DurationMs: 54.88, Summary: "模拟结果：3 个探测全部收到回复，平均 14.96 ms。",
				Fields: []DiagnosticField{
					{"发送", "3"}, {"收到", "3"}, {"丢包率", "0%"}, {"最短 RTT", "12.27 ms"}, {"平均 RTT", "14.96 ms"}, {"最长 RTT", "17.65 ms"},
				},
				Lines: []string{
					"64 bytes from 192.0.2.10: icmp_seq=1 ttl=57 time=13.88 ms（演示模拟）",
					"64 bytes from 192.0.2.10: icmp_seq=2 ttl=57 time=15.12 ms（演示模拟）",
					"64 bytes from 192.0.2.10: icmp_seq=3 ttl=57 time=17.22 ms（演示模拟）",
				},
				Error: nil,
			},
		},
		{
			name: "ping-offline", kind: "ping", body: `{"host":"offline.example","count":2}`,
			want: DiagnosticResult{
				Kind: DiagnosticPing, Target: "offline.example", Mode: ModeDemo, Source: "demo-simulator", Simulated: true, OK: false,
				StartedAt: demoEpoch, DurationMs: 45.88, Summary: "模拟结果：目标不可达，100% 丢包。",
				Fields: []DiagnosticField{{"发送", "2"}, {"收到", "0"}, {"丢包率", "100%"}},
				Lines:  []string{"模拟请求 1：请求超时。", "模拟请求 2：请求超时。"},
				Error:  nil,
			},
		},
		{
			name: "traceroute", kind: "traceroute", body: `{"host":"192.0.2.10","maxHops":8}`,
			want: DiagnosticResult{
				Kind: DiagnosticTraceroute, Target: "192.0.2.10", Mode: ModeDemo, Source: "demo-simulator", Simulated: true, OK: true,
				StartedAt: demoEpoch, DurationMs: 144, Summary: "模拟结果：经过 3 跳到达 192.0.2.10。",
				Fields: []DiagnosticField{{"观察到的跳数", "3"}, {"目标地址", "192.0.2.10"}},
				Lines: []string{
					"1  10.10.10.1  18.95 ms（演示模拟）",
					"2  172.16.0.1  12.76 ms（演示模拟）",
					"3  192.0.2.10  12.33 ms（目标，演示模拟）",
				},
				Error: nil,
			},
		},
		{
			name: "traceroute-offline", kind: "traceroute", body: `{"host":"offline.example","maxHops":8}`,
			want: DiagnosticResult{
				Kind: DiagnosticTraceroute, Target: "offline.example", Mode: ModeDemo, Source: "demo-simulator", Simulated: true, OK: false,
				StartedAt: demoEpoch, DurationMs: 3080, Summary: "模拟结果：追踪在中间跳后超时，目标不可达。",
				Fields: []DiagnosticField{{"观察到跳数", "1"}, {"目标响应", "否"}},
				Lines: []string{
					"1  10.10.10.1  0.82 ms（演示模拟）",
					"2  *  *  *",
					"3  *  *  *  目标 offline.example 未响应（演示模拟）",
				},
				Error: nil,
			},
		},
		{
			name: "dns-a", kind: "dns", body: `{"hostname":"nas.finance.example","type":"A"}`,
			want: DiagnosticResult{
				Kind: DiagnosticDNS, Target: "nas.finance.example", Mode: ModeDemo, Source: "demo-simulator", Simulated: true, OK: true,
				StartedAt: demoEpoch, DurationMs: 72, Summary: "模拟结果：解析到 2 条 A 记录。",
				Fields: []DiagnosticField{{"记录类型", "A"}, {"记录数量", "2"}},
				Lines:  []string{"203.0.113.27", "203.0.113.105"},
				Error:  nil,
			},
		},
		{
			name: "dns-aaaa", kind: "dns", body: `{"hostname":"nas.finance.example","type":"AAAA"}`,
			want: DiagnosticResult{
				Kind: DiagnosticDNS, Target: "nas.finance.example", Mode: ModeDemo, Source: "demo-simulator", Simulated: true, OK: true,
				StartedAt: demoEpoch, DurationMs: 45, Summary: "模拟结果：解析到 1 条 AAAA 记录。",
				Fields: []DiagnosticField{{"记录类型", "AAAA"}, {"记录数量", "1"}},
				Lines:  []string{"2001:db8::1cd8:eb83"},
				Error:  nil,
			},
		},
		{
			name: "dns-cname", kind: "dns", body: `{"hostname":"nas.finance.example","type":"CNAME"}`,
			want: DiagnosticResult{
				Kind: DiagnosticDNS, Target: "nas.finance.example", Mode: ModeDemo, Source: "demo-simulator", Simulated: true, OK: true,
				StartedAt: demoEpoch, DurationMs: 87, Summary: "模拟结果：解析到 1 条 CNAME 记录。",
				Fields: []DiagnosticField{{"记录类型", "CNAME"}, {"记录数量", "1"}},
				Lines:  []string{"nas-edge.cdn.example."},
				Error:  nil,
			},
		},
		{
			name: "dns-mx", kind: "dns", body: `{"hostname":"nas.finance.example","type":"MX"}`,
			want: DiagnosticResult{
				Kind: DiagnosticDNS, Target: "nas.finance.example", Mode: ModeDemo, Source: "demo-simulator", Simulated: true, OK: true,
				StartedAt: demoEpoch, DurationMs: 46, Summary: "模拟结果：解析到 2 条 MX 记录。",
				Fields: []DiagnosticField{{"记录类型", "MX"}, {"记录数量", "2"}},
				Lines:  []string{"10 mail1.nas.finance.example.", "20 mail2.nas.finance.example."},
				Error:  nil,
			},
		},
		{
			name: "dns-txt", kind: "dns", body: `{"hostname":"nas.finance.example","type":"TXT"}`,
			want: DiagnosticResult{
				Kind: DiagnosticDNS, Target: "nas.finance.example", Mode: ModeDemo, Source: "demo-simulator", Simulated: true, OK: true,
				StartedAt: demoEpoch, DurationMs: 13, Summary: "模拟结果：解析到 2 条 TXT 记录。",
				Fields: []DiagnosticField{{"记录类型", "TXT"}, {"记录数量", "2"}},
				Lines:  []string{`"v=spf1 include:mail.example -all"`, `"vantage-demo-verification=simulated"`},
				Error:  nil,
			},
		},
		{
			name: "dns-ns", kind: "dns", body: `{"hostname":"nas.finance.example","type":"NS"}`,
			want: DiagnosticResult{
				Kind: DiagnosticDNS, Target: "nas.finance.example", Mode: ModeDemo, Source: "demo-simulator", Simulated: true, OK: true,
				StartedAt: demoEpoch, DurationMs: 80, Summary: "模拟结果：解析到 2 条 NS 记录。",
				Fields: []DiagnosticField{{"记录类型", "NS"}, {"记录数量", "2"}},
				Lines:  []string{"ns1.nas.finance.example.", "ns2.nas.finance.example."},
				Error:  nil,
			},
		},
		{
			name: "dns-offline", kind: "dns", body: `{"hostname":"offline.invalid","type":"A"}`,
			want: DiagnosticResult{
				Kind: DiagnosticDNS, Target: "offline.invalid", Mode: ModeDemo, Source: "demo-simulator", Simulated: true, OK: false,
				StartedAt: demoEpoch, DurationMs: 36, Summary: "模拟结果：offline.invalid 未找到 A 记录。",
				Fields: []DiagnosticField{{"记录类型", "A"}, {"记录数量", "0"}},
				Lines:  []string{"A: NXDOMAIN（演示模拟）"},
				Error:  strPtr("DOMAIN_NOT_FOUND"),
			},
		},
		{
			name: "tcp-open", kind: "tcp", body: `{"host":"192.0.2.10","port":443}`,
			want: DiagnosticResult{
				Kind: DiagnosticTCP, Target: "192.0.2.10:443", Mode: ModeDemo, Source: "demo-simulator", Simulated: true, OK: true,
				StartedAt: demoEpoch, DurationMs: 41.08, Summary: "模拟结果：192.0.2.10:443 可以建立 TCP 连接。",
				Fields: []DiagnosticField{
					{"目标主机", "192.0.2.10"}, {"TCP 端口", "443"}, {"连接状态", "开放 / 可建立连接"}, {"连接耗时", "41.08 ms"},
				},
				Lines: []string{"TCP 192.0.2.10:443 可建立连接（演示模拟）"},
				Error: nil,
			},
		},
		{
			name: "tcp-port9", kind: "tcp", body: `{"host":"192.0.2.10","port":9}`,
			want: DiagnosticResult{
				Kind: DiagnosticTCP, Target: "192.0.2.10:9", Mode: ModeDemo, Source: "demo-simulator", Simulated: true, OK: false,
				StartedAt: demoEpoch, DurationMs: 2000, Summary: "模拟结果：192.0.2.10 不可达。",
				Fields: []DiagnosticField{{"目标主机", "192.0.2.10"}, {"TCP 端口", "9"}, {"连接状态", "不可达"}},
				Lines:  []string{"目标 192.0.2.10 不可达（演示模拟）"},
				Error:  strPtr("HOST_UNREACHABLE"),
			},
		},
		{
			name: "tcp-offline", kind: "tcp", body: `{"host":"offline.example","port":443}`,
			want: DiagnosticResult{
				Kind: DiagnosticTCP, Target: "offline.example:443", Mode: ModeDemo, Source: "demo-simulator", Simulated: true, OK: false,
				StartedAt: demoEpoch, DurationMs: 2000, Summary: "模拟结果：offline.example 不可达。",
				Fields: []DiagnosticField{{"目标主机", "offline.example"}, {"TCP 端口", "443"}, {"连接状态", "不可达"}},
				Lines:  []string{"目标 offline.example 不可达（演示模拟）"},
				Error:  strPtr("HOST_UNREACHABLE"),
			},
		},
		{
			name: "tcp-closed", kind: "tcp", body: `{"host":"192.0.2.10","port":81}`,
			want: DiagnosticResult{
				Kind: DiagnosticTCP, Target: "192.0.2.10:81", Mode: ModeDemo, Source: "demo-simulator", Simulated: true, OK: false,
				StartedAt: demoEpoch, DurationMs: 514, Summary: "模拟结果：192.0.2.10:81 未开放。",
				Fields: []DiagnosticField{{"目标主机", "192.0.2.10"}, {"TCP 端口", "81"}, {"连接状态", "连接被拒绝或超时"}},
				Lines:  []string{"TCP 192.0.2.10:81 连接被拒绝（演示模拟）"},
				Error:  strPtr("CONNECTION_REFUSED"),
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			first, err := service.Dispatch(context.Background(), tc.kind, []byte(tc.body))
			if err != nil {
				t.Fatalf("Dispatch: %v", err)
			}
			if !reflect.DeepEqual(first, tc.want) {
				t.Fatalf("golden mismatch\n got: %s\nwant: %s", mustJSON(t, first), mustJSON(t, tc.want))
			}
			second, err := service.Dispatch(context.Background(), tc.kind, []byte(tc.body))
			if err != nil {
				t.Fatalf("second Dispatch: %v", err)
			}
			if !reflect.DeepEqual(first, second) {
				t.Fatalf("demo result is not deterministic\nfirst: %s\nsecond: %s", mustJSON(t, first), mustJSON(t, second))
			}
			frozen, _ := json.Marshal(first)
			if !strings.Contains(string(frozen), `"error":`) {
				t.Fatalf("error field missing from JSON: %s", frozen)
			}
			if tc.want.Error == nil && !strings.Contains(string(frozen), `"error":null`) {
				t.Fatalf("nil error must serialize as null: %s", frozen)
			}
		})
	}
	if runnerCalls != 0 {
		t.Fatalf("demo diagnostics called the host runner %d times", runnerCalls)
	}
}

func TestDemoE2EExpectations(t *testing.T) {
	service := NewDiagnosticsService(DiagnosticsConfig{Mode: ModeDemo, Clock: fixedClock(demoEpoch)})
	ping, err := service.Dispatch(context.Background(), "ping", []byte(`{"host":"192.0.2.10","count":3}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(ping.Lines, "\n"), "icmp_seq=1") {
		t.Fatalf("ping output lacks icmp_seq=1: %v", ping.Lines)
	}
	dns, err := service.Dispatch(context.Background(), "dns", []byte(`{"hostname":"nas.finance.example","type":"A"}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(dns.Lines) != 2 {
		t.Fatalf("expected two A records, got %v", dns.Lines)
	}
	for _, line := range dns.Lines {
		if !strings.HasPrefix(line, "203.0.113.") {
			t.Fatalf("A record outside documentation range: %q", line)
		}
	}
	tcp, err := service.Dispatch(context.Background(), "tcp", []byte(`{"host":"192.0.2.10","port":443}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tcp.Summary, "可以建立 TCP 连接") {
		t.Fatalf("TCP summary mismatch: %q", tcp.Summary)
	}
}

func TestDemoDefaultsAndTargetNormalization(t *testing.T) {
	service := NewDiagnosticsService(DiagnosticsConfig{Mode: ModeDemo, Clock: fixedClock(demoEpoch)})
	ping, err := service.Dispatch(context.Background(), "ping", []byte(`{"host":" Example.COM. "}`))
	if err != nil {
		t.Fatal(err)
	}
	if ping.Target != "example.com" {
		t.Fatalf("host was not normalized: %q", ping.Target)
	}
	if got := fieldValue(ping, "发送"); got != "3" {
		t.Fatalf("default count = %q, want 3", got)
	}
	trace, err := service.Dispatch(context.Background(), "traceroute", []byte(`{"host":"192.0.2.10"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := fieldValue(trace, "观察到的跳数"); got == "" {
		t.Fatalf("trace fields missing: %#v", trace.Fields)
	}
	if trace.OK && len(trace.Lines) < 2 {
		t.Fatalf("default traceroute returned fewer than 2 hops: %v", trace.Lines)
	}
	for _, host := range []string{"localhost", "2001:db8::1", "192.0.2.10"} {
		result, err := service.Dispatch(context.Background(), "ping", []byte(`{"host":"`+host+`","count":1}`))
		if err != nil {
			t.Fatalf("host %q rejected: %v", host, err)
		}
		if len(result.Lines) != 1 {
			t.Fatalf("host %q lines: %v", host, result.Lines)
		}
	}
}

func fieldValue(result DiagnosticResult, label string) string {
	for _, field := range result.Fields {
		if field.Label == label {
			return field.Value
		}
	}
	return ""
}
