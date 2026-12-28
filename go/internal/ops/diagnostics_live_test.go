package ops

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func intPtrForTest(value int) *int { return &value }

func atoiOrFail(t *testing.T, value string) int {
	t.Helper()
	parsed, err := strconv.Atoi(value)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func itoaForTest(value int) string { return strconv.Itoa(value) }

func requireOpsError(t *testing.T, err error, status int, code string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected *ops.Error status %d code %s, got nil", status, code)
	}
	var opsErr *Error
	if !errors.As(err, &opsErr) {
		t.Fatalf("expected *ops.Error, got %T: %v", err, err)
	}
	if opsErr.Status != status || opsErr.Code != code {
		t.Fatalf("error = %d/%s (%s), want %d/%s", opsErr.Status, opsErr.Code, opsErr.Message, status, code)
	}
}

func TestNormalizeDiagnosticHost(t *testing.T) {
	valid := map[string]string{
		"192.0.2.10":        "192.0.2.10",
		" 192.0.2.10 ":      "192.0.2.10",
		"192.0.2.10.":       "192.0.2.10",
		" Example.COM. ":    "example.com",
		"localhost":         "localhost",
		"edge-gw-01.lab":    "edge-gw-01.lab",
		"a":                 "a",
		"0":                 "0",
		"2001:DB8::1":       "2001:db8::1",
		"fd7a:115c:a1e0::1": "fd7a:115c:a1e0::1",
		"::1":               "::1",
		"010.0.0.1":         "010.0.0.1",
		"192.0.2.256":       "192.0.2.256",
	}
	for raw, want := range valid {
		got, err := NormalizeDiagnosticHost(raw)
		if err != nil {
			t.Errorf("NormalizeDiagnosticHost(%q) error: %v", raw, err)
			continue
		}
		if got != want {
			t.Errorf("NormalizeDiagnosticHost(%q) = %q, want %q", raw, got, want)
		}
	}
	longLabel := strings.Repeat("a", 64) + ".example"
	invalid := []string{
		"", "   ", "127.0.0.1; whoami", "-f", "bad host", "http://192.0.2.10", "https://example.com",
		"192.0.2.10\nid", "192.0.2.10\r\necho pwn", "`whoami`", "$(whoami)", "a|b", "a&b", "a/b", "a\\b", "a'b", `a"b`,
		"a..b", ".example", "example..", "-a.example", "a-.example", "a_b.example", longLabel,
		strings.Repeat("a", 254), "fe80::1%eth0", "例子.example", "a\x00.example",
		"user@example.com", "example.com:80", "[2001:db8::1]",
	}
	for _, raw := range invalid {
		if got, err := NormalizeDiagnosticHost(raw); err == nil {
			t.Errorf("NormalizeDiagnosticHost(%q) accepted as %q", raw, got)
			continue
		}
		requireOpsError(t, mustNormalizeHost(raw), 400, "VALIDATION_ERROR")
	}
}

func mustNormalizeHost(raw string) error {
	_, err := NormalizeDiagnosticHost(raw)
	return err
}

func TestDispatchStrictValidationNeverRunsProbe(t *testing.T) {
	runnerCalls := 0
	service := NewDiagnosticsService(DiagnosticsConfig{
		Mode:       ModeLive,
		Clock:      fixedClock(demoEpoch),
		Platform:   "linux",
		Env:        map[string]string{},
		FileExists: func(string) bool { return true },
		Runner: CommandRunnerFunc(func(context.Context, string, []string, time.Duration) (CommandOutcome, error) {
			runnerCalls++
			return CommandOutcome{}, nil
		}),
	})
	cases := []struct {
		name string
		kind string
		body string
	}{
		{"ping shell", "ping", `{"host":"127.0.0.1; whoami"}`},
		{"ping flag", "ping", `{"host":"-f"}`},
		{"ping count high", "ping", `{"host":"192.0.2.10","count":9}`},
		{"ping count zero", "ping", `{"host":"192.0.2.10","count":0}`},
		{"ping count float", "ping", `{"host":"192.0.2.10","count":2.5}`},
		{"ping count string", "ping", `{"host":"192.0.2.10","count":"3"}`},
		{"ping count null", "ping", `{"host":"192.0.2.10","count":null}`},
		{"ping missing host", "ping", `{}`},
		{"ping host null", "ping", `{"host":null}`},
		{"ping host number", "ping", `{"host":42}`},
		{"ping extra", "ping", `{"host":"192.0.2.10","extra":true}`},
		{"ping case key", "ping", `{"Host":"192.0.2.10"}`},
		{"ping array body", "ping", `[]`},
		{"ping null body", "ping", `null`},
		{"ping trailing json", "ping", `{"host":"192.0.2.10"} {}`},
		{"ping options injection", "ping", `{"host":"192.0.2.10","count":3,"args":["-c","9"]}`},
		{"trace bad host", "traceroute", `{"host":"bad host","maxHops":4}`},
		{"trace hops zero", "traceroute", `{"host":"192.0.2.10","maxHops":0}`},
		{"trace hops high", "traceroute", `{"host":"192.0.2.10","maxHops":17}`},
		{"trace hops string", "traceroute", `{"host":"192.0.2.10","maxHops":"8"}`},
		{"trace extra", "traceroute", `{"host":"192.0.2.10","extra":1}`},
		{"trace missing host", "traceroute", `{"maxHops":8}`},
		{"dns ipv4", "dns", `{"hostname":"192.0.2.10","type":"A"}`},
		{"dns ipv6", "dns", `{"hostname":"2001:db8::1","type":"AAAA"}`},
		{"dns bad type", "dns", `{"hostname":"example.com","type":"PTR"}`},
		{"dns lower type", "dns", `{"hostname":"example.com","type":"a"}`},
		{"dns missing type", "dns", `{"hostname":"example.com"}`},
		{"dns type null", "dns", `{"hostname":"example.com","type":null}`},
		{"dns extra", "dns", `{"hostname":"example.com","type":"A","server":"x"}`},
		{"tcp port high", "tcp", `{"host":"192.0.2.10","port":70000}`},
		{"tcp port zero", "tcp", `{"host":"192.0.2.10","port":0}`},
		{"tcp port float", "tcp", `{"host":"192.0.2.10","port":443.5}`},
		{"tcp port string", "tcp", `{"host":"192.0.2.10","port":"443"}`},
		{"tcp port null", "tcp", `{"host":"192.0.2.10","port":null}`},
		{"tcp port missing", "tcp", `{"host":"192.0.2.10"}`},
		{"tcp injection host", "tcp", `{"host":"192.0.2.10 && id","port":443}`},
		{"tcp extra", "tcp", `{"host":"192.0.2.10","port":443,"extra":true}`},
		{"unknown kind", "whois", `{"host":"192.0.2.10"}`},
		{"empty body", "ping", ``},
		{"malformed", "ping", `{"host":`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := runnerCalls
			_, err := service.Dispatch(context.Background(), tc.kind, []byte(tc.body))
			requireOpsError(t, err, 400, "VALIDATION_ERROR")
			if runnerCalls != before {
				t.Fatalf("invalid request reached the probe runner")
			}
		})
	}
}

func TestParsePingOutput(t *testing.T) {
	english := `PING 192.0.2.10 (192.0.2.10) 56(84) bytes of data.
64 bytes from 192.0.2.10: icmp_seq=1 ttl=57 time=12.3 ms
64 bytes from 192.0.2.10: icmp_seq=2 ttl=57 time=13.5 ms
64 bytes from 192.0.2.10: icmp_seq=3 ttl=57 time=14.7 ms

--- 192.0.2.10 ping statistics ---
3 packets transmitted, 3 received, 0% packet loss, time 2003ms
rtt min/avg/max/mdev = 12.300/13.500/14.700/0.980 ms
`
	windows := `Pinging 192.0.2.10 with 32 bytes of data:
Reply from 192.0.2.10: bytes=32 time=12ms TTL=57
Reply from 192.0.2.10: bytes=32 time<1ms TTL=57
Reply from 192.0.2.10: bytes=32 time=14ms TTL=57
Reply from 192.0.2.10: bytes=32 time=13ms TTL=57
Ping statistics for 192.0.2.10:
    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),
`
	localizedFallback := `応答: TTL=57 <1ms
応答: TTL=57 =2.5ms
受信 = 2
0% の損失
`
	partial := `3 packets transmitted, 2 received, 33.33% packet loss
64 bytes from 192.0.2.10: icmp_seq=1 ttl=57 time=10 ms
64 bytes from 192.0.2.10: icmp_seq=2 ttl=57 time=20 ms
`
	allLost := `3 packets transmitted, 0 received, 100% packet loss`
	derivedLoss := `Reply from 192.0.2.10: bytes=32 time=5ms TTL=57
Reply from 192.0.2.10: bytes=32 time=7ms TTL=57
Received = 2`
	cases := []struct {
		name string
		text string
		sent int
		want PingStats
	}{
		{"english", english, 3, PingStats{Received: 3, LossPercent: 0, RTTs: []float64{12.3, 13.5, 14.7}}},
		{"windows equals and less-than rtt", windows, 4, PingStats{Received: 4, LossPercent: 0, RTTs: []float64{12, 1, 14, 13}}},
		{"japanese ttl fallback and loss", localizedFallback, 2, PingStats{Received: 2, LossPercent: 0, RTTs: []float64{1, 2.5}}},
		{"partial loss", partial, 3, PingStats{Received: 2, LossPercent: 33.33, RTTs: []float64{10, 20}}},
		{"all lost", allLost, 3, PingStats{Received: 0, LossPercent: 100, RTTs: []float64{}}},
		{"loss derived from received", derivedLoss, 4, PingStats{Received: 2, LossPercent: 50, RTTs: []float64{5, 7}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ParsePingOutput(tc.text, tc.sent)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("ParsePingOutput = %#v, want %#v", got, tc.want)
			}
		})
	}
}

type recordingRunner struct {
	outcome    CommandOutcome
	err        error
	calls      int
	executable string
	args       []string
	timeout    time.Duration
}

func (r *recordingRunner) Run(_ context.Context, executable string, args []string, timeout time.Duration) (CommandOutcome, error) {
	r.calls++
	r.executable = executable
	r.args = append([]string(nil), args...)
	r.timeout = timeout
	return r.outcome, r.err
}

const englishPingOutput = `PING 192.0.2.10 (192.0.2.10) 56(84) bytes of data.
64 bytes from 192.0.2.10: icmp_seq=1 ttl=57 time=12.3 ms
64 bytes from 192.0.2.10: icmp_seq=2 ttl=57 time=13.5 ms
64 bytes from 192.0.2.10: icmp_seq=3 ttl=57 time=14.7 ms

--- 192.0.2.10 ping statistics ---
3 packets transmitted, 3 received, 0% packet loss, time 2003ms
`

func TestLivePingLinuxFakeRunner(t *testing.T) {
	runner := &recordingRunner{outcome: CommandOutcome{Stdout: englishPingOutput, ExitCode: 0}}
	service := NewDiagnosticsService(DiagnosticsConfig{
		Mode: ModeLive, Clock: fixedClock(demoEpoch), Runner: runner, Platform: "linux", Env: map[string]string{},
		FileExists: func(candidate string) bool { return candidate == "/usr/bin/ping" },
	})
	got, err := service.Dispatch(context.Background(), "ping", []byte(`{"host":"192.0.2.10","count":3}`))
	if err != nil {
		t.Fatal(err)
	}
	if runner.calls != 1 || runner.executable != "/usr/bin/ping" {
		t.Fatalf("runner calls=%d executable=%q", runner.calls, runner.executable)
	}
	wantArgs := []string{"-n", "-c", "3", "-W", "2", "192.0.2.10"}
	if !reflect.DeepEqual(runner.args, wantArgs) {
		t.Fatalf("ping args = %q, want %q", runner.args, wantArgs)
	}
	if runner.timeout != 12*time.Second {
		t.Fatalf("ping timeout = %v", runner.timeout)
	}
	if got.Mode != ModeLive || got.Source != "console-host" || got.Simulated || !got.OK || got.Error != nil {
		t.Fatalf("unexpected live result flags: %#v", got)
	}
	if got.StartedAt != demoEpoch || got.DurationMs != 0 || got.Target != "192.0.2.10" {
		t.Fatalf("unexpected live metadata: %#v", got)
	}
	wantFields := []DiagnosticField{
		{"发送", "3"}, {"收到", "3"}, {"丢包率", "0%"}, {"平均 RTT", "13.50 ms"}, {"最小 / 最大 RTT", "12.30 / 14.70 ms"},
	}
	if !reflect.DeepEqual(got.Fields, wantFields) {
		t.Fatalf("fields = %#v, want %#v", got.Fields, wantFields)
	}
	if got.Summary != "192.0.2.10 回复 3/3 个探测，丢包率 0%，平均 13.50 ms。" {
		t.Fatalf("summary = %q", got.Summary)
	}
	if len(got.Lines) == 0 || !strings.HasPrefix(got.Lines[0], "PING 192.0.2.10") {
		t.Fatalf("lines = %#v", got.Lines)
	}
}

func TestLivePingPlatformArgsAndPartialExit(t *testing.T) {
	windowsOutput := `Pinging 192.0.2.10 with 32 bytes of data:
Reply from 192.0.2.10: bytes=32 time=12ms TTL=57
Reply from 192.0.2.10: bytes=32 time<1ms TTL=57
Reply from 192.0.2.10: bytes=32 time=14ms TTL=57
Reply from 192.0.2.10: bytes=32 time=13ms TTL=57
Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),
`
	cases := []struct {
		name       string
		platform   string
		env        map[string]string
		exists     func(string) bool
		stdout     string
		count      string
		wantExe    string
		wantArgs   []string
		wantAvg    string
		wantFormat string
	}{
		{
			name: "windows", platform: "windows", env: map[string]string{"SystemRoot": `D:\WinRoot`, "windir": `E:\Ignored`},
			exists: func(c string) bool { return c == `D:\WinRoot\System32\ping.exe` }, stdout: windowsOutput, count: "4",
			wantExe: `D:\WinRoot\System32\ping.exe`, wantArgs: []string{"-n", "4", "-w", "2000", "192.0.2.10"},
			wantAvg: "10.00 ms", wantFormat: "最小 / 最大 RTT",
		},
		{
			name: "darwin", platform: "darwin", env: map[string]string{},
			exists: func(c string) bool { return c == "/sbin/ping" }, stdout: `64 bytes from 192.0.2.10: icmp_seq=1 ttl=57 time=5.0 ms
1 packets transmitted, 1 packets received, 0.0% packet loss
`, count: "1", wantExe: "/sbin/ping", wantArgs: []string{"-n", "-c", "1", "-W", "2000", "192.0.2.10"},
			wantAvg: "5.00 ms", wantFormat: "最小 / 最大 RTT",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := &recordingRunner{outcome: CommandOutcome{Stdout: tc.stdout, ExitCode: 0}}
			service := NewDiagnosticsService(DiagnosticsConfig{
				Mode: ModeLive, Clock: fixedClock(demoEpoch), Runner: runner, Platform: tc.platform, Env: tc.env, FileExists: tc.exists,
			})
			got, err := service.Ping(context.Background(), PingRequest{Host: "192.0.2.10", Count: intPtrForTest(atoiOrFail(t, tc.count))})
			if err != nil {
				t.Fatal(err)
			}
			if runner.executable != tc.wantExe || !reflect.DeepEqual(runner.args, tc.wantArgs) {
				t.Fatalf("executable=%q args=%q, want %q %q", runner.executable, runner.args, tc.wantExe, tc.wantArgs)
			}
			if !got.OK || got.Error != nil {
				t.Fatalf("ping failed: %#v", got)
			}
			if fieldValue(got, "平均 RTT") != tc.wantAvg {
				t.Fatalf("avg = %q, want %q; fields=%#v", fieldValue(got, "平均 RTT"), tc.wantAvg, got.Fields)
			}
			if fieldValue(got, tc.wantFormat) == "" {
				t.Fatalf("missing %q in %#v", tc.wantFormat, got.Fields)
			}
		})
	}

	t.Run("partial loss exit code 1 still succeeds", func(t *testing.T) {
		output := "3 packets transmitted, 2 received, 33.33% packet loss\n64 bytes from 192.0.2.10: icmp_seq=1 ttl=57 time=10 ms\n64 bytes from 192.0.2.10: icmp_seq=2 ttl=57 time=20 ms\n"
		runner := &recordingRunner{outcome: CommandOutcome{Stdout: output, ExitCode: 1}}
		service := NewDiagnosticsService(DiagnosticsConfig{Mode: ModeLive, Clock: fixedClock(demoEpoch), Runner: runner, Platform: "linux", Env: map[string]string{}, FileExists: func(string) bool { return true }})
		got, err := service.Ping(context.Background(), PingRequest{Host: "192.0.2.10", Count: intPtrForTest(3)})
		if err != nil {
			t.Fatal(err)
		}
		if !got.OK || got.Error != nil || fieldValue(got, "丢包率") != "33.33%" || fieldValue(got, "平均 RTT") != "15.00 ms" {
			t.Fatalf("unexpected partial result: %#v summary=%q", got, got.Summary)
		}
	})

	t.Run("all lost exit code 1", func(t *testing.T) {
		runner := &recordingRunner{outcome: CommandOutcome{Stdout: "3 packets transmitted, 0 received, 100% packet loss\n", ExitCode: 1}}
		service := NewDiagnosticsService(DiagnosticsConfig{Mode: ModeLive, Clock: fixedClock(demoEpoch), Runner: runner, Platform: "linux", Env: map[string]string{}, FileExists: func(string) bool { return true }})
		got, _ := service.Ping(context.Background(), PingRequest{Host: "192.0.2.10", Count: intPtrForTest(3)})
		if got.OK || got.Error == nil || *got.Error != "NO_REPLY" || !strings.Contains(got.Summary, "100% 丢包") {
			t.Fatalf("unexpected total loss result: %#v", got)
		}
		if fieldValue(got, "平均 RTT") != "" {
			t.Fatalf("average RTT must be omitted when no replies: %#v", got.Fields)
		}
	})
}

func TestLivePingUnavailableTimeoutAndMissing(t *testing.T) {
	runner := &recordingRunner{}
	service := NewDiagnosticsService(DiagnosticsConfig{
		Mode: ModeLive, Clock: fixedClock(demoEpoch), Runner: runner, Platform: "linux", Env: map[string]string{}, FileExists: func(string) bool { return false },
	})
	got, err := service.Dispatch(context.Background(), "ping", []byte(`{"host":"192.0.2.10"}`))
	if err != nil {
		t.Fatal(err)
	}
	if runner.calls != 0 || got.OK || got.Error == nil || *got.Error != "PING_UNAVAILABLE" || got.Summary != "控制台服务器无法执行 ping 命令。" {
		t.Fatalf("unavailable result: calls=%d %#v", runner.calls, got)
	}
	if got.Fields == nil || got.Lines == nil || len(got.Fields) != 0 || len(got.Lines) != 0 {
		t.Fatalf("unavailable result must contain empty non-nil arrays: %#v", got)
	}

	timeoutRunner := &recordingRunner{outcome: CommandOutcome{Stdout: "partial line\n", TimedOut: true, ExitCode: -1}, err: context.DeadlineExceeded}
	timeoutService := NewDiagnosticsService(DiagnosticsConfig{Mode: ModeLive, Clock: fixedClock(demoEpoch), Runner: timeoutRunner, Platform: "linux", Env: map[string]string{}, FileExists: func(string) bool { return true }})
	got, _ = timeoutService.Ping(context.Background(), PingRequest{Host: "192.0.2.10"})
	if got.OK || got.Error == nil || *got.Error != "TIMEOUT" || got.Summary != "探测超时，未在限定时间内完成。" {
		t.Fatalf("timeout result: %#v", got)
	}
	if !reflect.DeepEqual(got.Lines, []string{"partial line"}) {
		t.Fatalf("timeout partial lines = %#v", got.Lines)
	}

	missingRunner := &recordingRunner{outcome: CommandOutcome{Missing: true, ExitCode: -1}, err: fs.ErrNotExist}
	missingService := NewDiagnosticsService(DiagnosticsConfig{Mode: ModeLive, Clock: fixedClock(demoEpoch), Runner: missingRunner, Platform: "linux", Env: map[string]string{}, FileExists: func(string) bool { return true }})
	got, _ = missingService.Ping(context.Background(), PingRequest{Host: "192.0.2.10"})
	if got.Error == nil || *got.Error != "PING_UNAVAILABLE" {
		t.Fatalf("runner ENOENT result: %#v", got)
	}
}

func TestLiveTracerouteFakeRunner(t *testing.T) {
	output := "traceroute to 192.0.2.10 (192.0.2.10), 8 hops max, 60 byte packets\n 1  10.10.10.1  0.822 ms\n 2  172.16.0.1  1.234 ms\n 3  192.0.2.10  2.345 ms\n"
	runner := &recordingRunner{outcome: CommandOutcome{Stdout: output, ExitCode: 0}}
	service := NewDiagnosticsService(DiagnosticsConfig{
		Mode: ModeLive, Clock: fixedClock(demoEpoch), Runner: runner, Platform: "linux", Env: map[string]string{},
		FileExists: func(candidate string) bool { return candidate == "/usr/bin/traceroute" },
	})
	got, err := service.Dispatch(context.Background(), "traceroute", []byte(`{"host":"192.0.2.10","maxHops":8}`))
	if err != nil {
		t.Fatal(err)
	}
	if runner.calls != 1 || runner.executable != "/usr/bin/traceroute" {
		t.Fatalf("runner executable=%q calls=%d", runner.executable, runner.calls)
	}
	wantArgs := []string{"-n", "-m", "8", "-w", "1", "-q", "1", "192.0.2.10"}
	if !reflect.DeepEqual(runner.args, wantArgs) || runner.timeout != 18*time.Second {
		t.Fatalf("args=%q timeout=%v, want %q 18s", runner.args, runner.timeout, wantArgs)
	}
	if !got.OK || got.Error != nil || got.Mode != ModeLive || got.DurationMs != 0 {
		t.Fatalf("unexpected trace result: %#v", got)
	}
	wantFields := []DiagnosticField{{"最大跳数", "8"}, {"观察到跳数", "3"}, {"退出码", "0"}}
	if !reflect.DeepEqual(got.Fields, wantFields) {
		t.Fatalf("fields=%#v want %#v", got.Fields, wantFields)
	}
	if len(got.Lines) != 4 || !strings.HasPrefix(got.Lines[1], " 1  10.10.10.1") {
		t.Fatalf("lines=%#v", got.Lines)
	}
	if got.Summary != "路径追踪完成，输出包含 3 跳；请结合逐跳延迟与超时标记判断路径。" {
		t.Fatalf("summary=%q", got.Summary)
	}

	t.Run("windows tracert args", func(t *testing.T) {
		winRunner := &recordingRunner{outcome: CommandOutcome{Stdout: "Tracing route to 192.0.2.10 over a maximum of 4 hops\r\n  1     1 ms  10.10.10.1\r\n  2     2 ms  192.0.2.10\r\n", ExitCode: 0}}
		winService := NewDiagnosticsService(DiagnosticsConfig{
			Mode: ModeLive, Clock: fixedClock(demoEpoch), Runner: winRunner, Platform: "windows", Env: map[string]string{"windir": `E:\WindowsNT`},
			FileExists: func(candidate string) bool { return candidate == `E:\WindowsNT\System32\tracert.exe` },
		})
		result, err := winService.Traceroute(context.Background(), TracerouteRequest{Host: "192.0.2.10", MaxHops: intPtrForTest(4)})
		if err != nil {
			t.Fatal(err)
		}
		if winRunner.executable != `E:\WindowsNT\System32\tracert.exe` {
			t.Fatalf("executable=%q", winRunner.executable)
		}
		want := []string{"-d", "-h", "4", "-w", "1000", "192.0.2.10"}
		if !reflect.DeepEqual(winRunner.args, want) || !result.OK {
			t.Fatalf("args=%q result=%#v", winRunner.args, result)
		}
		if fieldValue(result, "观察到跳数") != "2" {
			t.Fatalf("windows hops fields=%#v", result.Fields)
		}
	})
}

func TestLiveTracerouteFailureModes(t *testing.T) {
	t.Run("linux unavailable", func(t *testing.T) {
		service := NewDiagnosticsService(DiagnosticsConfig{Mode: ModeLive, Clock: fixedClock(demoEpoch), Platform: "linux", Env: map[string]string{}, FileExists: func(string) bool { return false }})
		got, _ := service.Traceroute(context.Background(), TracerouteRequest{Host: "192.0.2.10"})
		if got.Error == nil || *got.Error != "TRACEROUTE_UNAVAILABLE" || got.Summary != "控制台服务器未安装 traceroute 命令，无法执行路径追踪。" {
			t.Fatalf("unavailable=%#v", got)
		}
	})
	t.Run("windows unavailable", func(t *testing.T) {
		service := NewDiagnosticsService(DiagnosticsConfig{Mode: ModeLive, Clock: fixedClock(demoEpoch), Platform: "windows", Env: map[string]string{}, FileExists: func(string) bool { return false }})
		got, _ := service.Traceroute(context.Background(), TracerouteRequest{Host: "192.0.2.10"})
		if got.Error == nil || *got.Error != "TRACEROUTE_UNAVAILABLE" || got.Summary != "控制台服务器未找到 tracert 命令。" {
			t.Fatalf("unavailable=%#v", got)
		}
	})
	t.Run("timeout keeps observed hops", func(t *testing.T) {
		runner := &recordingRunner{outcome: CommandOutcome{Stdout: " 1  10.10.10.1  0.822 ms\n", TimedOut: true, ExitCode: -1}}
		service := NewDiagnosticsService(DiagnosticsConfig{Mode: ModeLive, Clock: fixedClock(demoEpoch), Runner: runner, Platform: "linux", Env: map[string]string{}, FileExists: func(string) bool { return true }})
		got, _ := service.Traceroute(context.Background(), TracerouteRequest{Host: "192.0.2.10"})
		if got.Error == nil || *got.Error != "TIMEOUT" || got.Summary != "路径追踪超时，仅返回已观察到的输出。" || len(got.Lines) != 1 {
			t.Fatalf("timeout=%#v", got)
		}
	})
	t.Run("nonzero exit is incomplete", func(t *testing.T) {
		runner := &recordingRunner{outcome: CommandOutcome{Stdout: " 1  10.10.10.1  0.822 ms\n", ExitCode: 1}}
		service := NewDiagnosticsService(DiagnosticsConfig{Mode: ModeLive, Clock: fixedClock(demoEpoch), Runner: runner, Platform: "linux", Env: map[string]string{}, FileExists: func(string) bool { return true }})
		got, _ := service.Traceroute(context.Background(), TracerouteRequest{Host: "192.0.2.10"})
		if got.OK || got.Error == nil || *got.Error != "TRACE_INCOMPLETE" || fieldValue(got, "退出码") != "1" {
			t.Fatalf("nonzero exit=%#v", got)
		}
	})
	t.Run("no hops", func(t *testing.T) {
		runner := &recordingRunner{outcome: CommandOutcome{Stdout: "traceroute: unknown host\n", ExitCode: 0}}
		service := NewDiagnosticsService(DiagnosticsConfig{Mode: ModeLive, Clock: fixedClock(demoEpoch), Runner: runner, Platform: "linux", Env: map[string]string{}, FileExists: func(string) bool { return true }})
		got, _ := service.Traceroute(context.Background(), TracerouteRequest{Host: "192.0.2.10"})
		if got.OK || got.Error == nil || *got.Error != "TRACE_INCOMPLETE" || got.Summary != "未观察到有效路由跳，目标可能不可达或 traceroute 被过滤。" {
			t.Fatalf("no hops=%#v", got)
		}
	})
}

type fakeResolver struct {
	ips   []net.IP
	cname string
	mx    []*net.MX
	txt   []string
	ns    []*net.NS
	err   error
}

func (f *fakeResolver) LookupIP(_ context.Context, _, _ string) ([]net.IP, error) {
	return append([]net.IP(nil), f.ips...), f.err
}
func (f *fakeResolver) LookupCNAME(context.Context, string) (string, error) {
	return f.cname, f.err
}
func (f *fakeResolver) LookupMX(context.Context, string) ([]*net.MX, error) {
	return append([]*net.MX(nil), f.mx...), f.err
}
func (f *fakeResolver) LookupTXT(context.Context, string) ([]string, error) {
	return append([]string(nil), f.txt...), f.err
}
func (f *fakeResolver) LookupNS(context.Context, string) ([]*net.NS, error) {
	return append([]*net.NS(nil), f.ns...), f.err
}

func TestLiveDNSRecordTypes(t *testing.T) {
	ips := []net.IP{net.ParseIP("192.0.2.10"), net.ParseIP("192.0.2.11")}
	resolver := &fakeResolver{
		ips: ips, cname: "edge.example.",
		mx:  []*net.MX{{Host: "mail1.example.", Pref: 10}, {Host: "mail2.example.", Pref: 20}},
		txt: []string{"v=spf1 include:mail.example -all", "vantage-verification"},
		ns:  []*net.NS{{Host: "ns1.example."}, {Host: "ns2.example."}},
	}
	service := NewDiagnosticsService(DiagnosticsConfig{Mode: ModeLive, Clock: fixedClock(demoEpoch), Resolver: resolver})
	cases := []struct {
		typeName string
		host     string
		lines    []string
	}{
		{"A", "nas.finance.example", []string{"192.0.2.10", "192.0.2.11"}},
		{"AAAA", "nas.finance.example", []string{"192.0.2.10", "192.0.2.11"}},
		{"CNAME", "nas.finance.example", []string{"edge.example."}},
		{"MX", "nas.finance.example", []string{"10 mail1.example.", "20 mail2.example."}},
		{"TXT", "nas.finance.example", []string{"v=spf1 include:mail.example -all", "vantage-verification"}},
		{"NS", "nas.finance.example", []string{"ns1.example.", "ns2.example."}},
	}
	for _, tc := range cases {
		t.Run(tc.typeName, func(t *testing.T) {
			got, err := service.Dispatch(context.Background(), "dns", []byte(`{"hostname":"`+tc.host+`","type":"`+tc.typeName+`"}`))
			if err != nil {
				t.Fatal(err)
			}
			if !got.OK || got.Error != nil || got.Mode != ModeLive || got.Source != "console-host" || got.Simulated {
				t.Fatalf("flags=%#v", got)
			}
			if !reflect.DeepEqual(got.Lines, tc.lines) {
				t.Fatalf("lines=%#v want %#v", got.Lines, tc.lines)
			}
			wantFields := []DiagnosticField{{"记录类型", tc.typeName}, {"记录数量", itoaForTest(len(tc.lines))}}
			if !reflect.DeepEqual(got.Fields, wantFields) {
				t.Fatalf("fields=%#v want %#v", got.Fields, wantFields)
			}
			wantSummary := "从控制台服务器系统 DNS 解析到 " + itoaForTest(len(tc.lines)) + " 条 " + tc.typeName + " 记录。"
			if got.Summary != wantSummary || got.StartedAt != demoEpoch || got.DurationMs != 0 {
				t.Fatalf("summary=%q metadata=%d/%v", got.Summary, got.StartedAt, got.DurationMs)
			}
		})
	}
}

func TestLiveDNSBoundsAndErrors(t *testing.T) {
	many := make([]net.IP, 0, 55)
	for index := 1; index <= 55; index++ {
		many = append(many, net.IPv4(192, 0, 2, byte(index)))
	}
	service := NewDiagnosticsService(DiagnosticsConfig{Mode: ModeLive, Clock: fixedClock(demoEpoch), Resolver: &fakeResolver{ips: many}})
	got, err := service.DNS(context.Background(), DNSRequest{Hostname: "many.example", Type: DNSA})
	if err != nil {
		t.Fatal(err)
	}
	if !got.OK || len(got.Lines) != 50 || fieldValue(got, "记录数量") != "55" || !strings.Contains(got.Summary, "55 条 A") {
		t.Fatalf("bounding failed: len(lines)=%d fields=%#v summary=%q", len(got.Lines), got.Fields, got.Summary)
	}

	t.Run("not found", func(t *testing.T) {
		resolver := &fakeResolver{err: &net.DNSError{Err: "no such host", Name: "missing.example", IsNotFound: true}}
		svc := NewDiagnosticsService(DiagnosticsConfig{Mode: ModeLive, Clock: fixedClock(demoEpoch), Resolver: resolver})
		result, _ := svc.DNS(context.Background(), DNSRequest{Hostname: "missing.example", Type: DNSA})
		if result.OK || result.Error == nil || *result.Error != "ENOTFOUND" || result.Summary != "missing.example 没有可用的 A 记录。" {
			t.Fatalf("not found=%#v", result)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		resolver := &fakeResolver{err: &net.DNSError{Err: "i/o timeout", IsTimeout: true}}
		svc := NewDiagnosticsService(DiagnosticsConfig{Mode: ModeLive, Clock: fixedClock(demoEpoch), Resolver: resolver})
		result, _ := svc.DNS(context.Background(), DNSRequest{Hostname: "slow.example", Type: DNSA})
		if result.OK || result.Error == nil || *result.Error != "ETIMEOUT" || result.Summary != "DNS 查询失败（ETIMEOUT）。" {
			t.Fatalf("timeout=%#v", result)
		}
	})
	t.Run("generic error", func(t *testing.T) {
		resolver := &fakeResolver{err: errors.New("boom")}
		svc := NewDiagnosticsService(DiagnosticsConfig{Mode: ModeLive, Clock: fixedClock(demoEpoch), Resolver: resolver})
		result, _ := svc.DNS(context.Background(), DNSRequest{Hostname: "broken.example", Type: DNSA})
		if result.Error == nil || *result.Error != "DNS_ERROR" || result.Summary != "DNS 查询失败（DNS_ERROR）。" {
			t.Fatalf("generic=%#v", result)
		}
	})
	t.Run("empty record set", func(t *testing.T) {
		resolver := &fakeResolver{}
		svc := NewDiagnosticsService(DiagnosticsConfig{Mode: ModeLive, Clock: fixedClock(demoEpoch), Resolver: resolver})
		result, _ := svc.DNS(context.Background(), DNSRequest{Hostname: "empty.example", Type: DNSNS})
		if result.OK || result.Error == nil || *result.Error != "NO_RECORDS" || fieldValue(result, "记录数量") != "0" || !strings.Contains(result.Summary, "解析到 0 条 NS") {
			t.Fatalf("empty=%#v", result)
		}
		if result.Lines == nil || len(result.Lines) != 0 {
			t.Fatalf("empty lines must be non-nil: %#v", result.Lines)
		}
	})
	t.Run("CNAME without alias is not a record", func(t *testing.T) {
		resolver := &fakeResolver{cname: "plain.example."}
		svc := NewDiagnosticsService(DiagnosticsConfig{Mode: ModeLive, Clock: fixedClock(demoEpoch), Resolver: resolver})
		result, _ := svc.DNS(context.Background(), DNSRequest{Hostname: "plain.example", Type: DNSCNAME})
		if result.OK || result.Error == nil || *result.Error != "NO_RECORDS" || fieldValue(result, "记录数量") != "0" || len(result.Lines) != 0 {
			t.Fatalf("canonical self-name must not be reported as alias: %#v", result)
		}
	})
}

func TestLiveTCPDialSeams(t *testing.T) {
	t.Run("success closes probe socket", func(t *testing.T) {
		client, server := net.Pipe()
		defer server.Close()
		serverRead := make(chan error, 1)
		go func() {
			buffer := make([]byte, 1)
			_, err := server.Read(buffer)
			serverRead <- err
		}()
		var gotNetwork, gotAddress string
		var hasDeadline bool
		service := NewDiagnosticsService(DiagnosticsConfig{
			Mode: ModeLive, Clock: fixedClock(demoEpoch),
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				_, hasDeadline = ctx.Deadline()
				gotNetwork, gotAddress = network, address
				return client, nil
			},
		})
		got, err := service.Dispatch(context.Background(), "tcp", []byte(`{"host":"192.0.2.10","port":443}`))
		if err != nil {
			t.Fatal(err)
		}
		select {
		case readErr := <-serverRead:
			if !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrClosedPipe) {
				t.Fatalf("probe socket was not closed after handshake: %v", readErr)
			}
		case <-time.After(time.Second):
			t.Fatal("probe socket stayed open after handshake")
		}
		if gotNetwork != "tcp" || gotAddress != "192.0.2.10:443" || !hasDeadline {
			t.Fatalf("dial network=%q address=%q deadline=%v", gotNetwork, gotAddress, hasDeadline)
		}
		if !got.OK || got.Error != nil || got.Mode != ModeLive || got.Simulated || got.Target != "192.0.2.10:443" {
			t.Fatalf("result=%#v", got)
		}
		wantFields := []DiagnosticField{{"目标主机", "192.0.2.10"}, {"TCP 端口", "443"}, {"连接状态", "开放 / 可建立连接"}, {"耗时", "0 ms"}}
		if !reflect.DeepEqual(got.Fields, wantFields) {
			t.Fatalf("fields=%#v want %#v", got.Fields, wantFields)
		}
		if got.Summary != "192.0.2.10:443 可以建立 TCP 连接，握手耗时 0 ms。" {
			t.Fatalf("summary=%q", got.Summary)
		}
		if !reflect.DeepEqual(got.Lines, []string{"已与 192.0.2.10:443 建立 TCP 连接，随后主动关闭探测套接字。"}) {
			t.Fatalf("lines=%#v", got.Lines)
		}
	})

	t.Run("ipv6 dial address is bracketed but display stays host:port", func(t *testing.T) {
		client, server := net.Pipe()
		defer server.Close()
		var dialAddress string
		service := NewDiagnosticsService(DiagnosticsConfig{
			Mode: ModeLive, Clock: fixedClock(demoEpoch),
			DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
				dialAddress = address
				return client, nil
			},
		})
		got, err := service.TCP(context.Background(), TCPRequest{Host: "2001:db8::1", Port: 443})
		if err != nil {
			t.Fatal(err)
		}
		if dialAddress != "[2001:db8::1]:443" || got.Target != "2001:db8::1:443" {
			t.Fatalf("dial=%q target=%q", dialAddress, got.Target)
		}
	})

	errorCases := []struct {
		name string
		err  error
		code string
	}{
		{"timeout", context.DeadlineExceeded, "ETIMEDOUT"},
		{"refused", errors.New("dial tcp 192.0.2.10:443: connect: connection refused"), "ECONNREFUSED"},
		{"network unreachable", errors.New("dial tcp: connect: network is unreachable"), "ENETUNREACH"},
		{"host unreachable", errors.New("dial tcp: connect: no route to host"), "EHOSTUNREACH"},
		{"generic", errors.New("something else"), "CONNECT_ERROR"},
	}
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			service := NewDiagnosticsService(DiagnosticsConfig{
				Mode: ModeLive, Clock: fixedClock(demoEpoch),
				DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, tc.err },
			})
			got, err := service.TCP(context.Background(), TCPRequest{Host: "192.0.2.10", Port: 443})
			if err != nil {
				t.Fatal(err)
			}
			if got.OK || got.Error == nil || *got.Error != tc.code {
				t.Fatalf("result=%#v want code %s", got, tc.code)
			}
			if fieldValue(got, "连接状态") != "未建立连接" || got.Summary != "192.0.2.10:443 无法建立 TCP 连接（"+tc.code+"）。" {
				t.Fatalf("summary=%q fields=%#v", got.Summary, got.Fields)
			}
			if !reflect.DeepEqual(got.Lines, []string{"连接 192.0.2.10:443 失败：" + tc.code}) {
				t.Fatalf("lines=%#v", got.Lines)
			}
		})
	}
}
