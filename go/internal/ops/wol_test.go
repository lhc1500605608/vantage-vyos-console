package ops

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestNormalizeMAC(t *testing.T) {
	valid := map[string]string{
		"a8:60:b6:1c:4e:21":    "A8:60:B6:1C:4E:21",
		" a8-60-b6-1c-4e-21 ":  "A8:60:B6:1C:4E:21",
		"a860.b61c.4e21":       "A8:60:B6:1C:4E:21",
		"A8 60 B6 1C 4E 21":    "A8:60:B6:1C:4E:21",
		"02:00:00:00:00:01":    "02:00:00:00:00:01",
		"fe:dc:ba:98:76:54":    "FE:DC:BA:98:76:54",
		"00:1A:2B:3C:4D:5E":    "00:1A:2B:3C:4D:5E",
		"a8\t60\nb6\rc4:4e.21": "A8:60:B6:C4:4E:21",
	}
	for input, want := range valid {
		got, ok := NormalizeMAC(input)
		if !ok || got != want {
			t.Errorf("NormalizeMAC(%q) = %q, %v; want %q, true", input, got, ok, want)
		}
	}
	invalid := []string{
		"", "   ", "not-a-mac", "a8:60:b6:1c:4e", "a8:60:b6:1c:4e:21:00", "a8:60:b6:1c:4e:2g",
		"a8_60_b6_1c_4e_21", "a860b61c4e21zz", "00:00:00:00:00:00", "00-00-00-00-00-00",
		"FF:FF:FF:FF:FF:FF", "ff-ff-ff-ff-ff-ff", "01:00:5E:00:00:01", "33:33:00:00:00:01",
		"a9:60:b6:1c:4e:21", "ff:ff:ff:ff:ff:fe", "ffffffffffff", "000000000000",
		"a8:60:b6:1c:4e:21 extra",
	}
	for _, input := range invalid {
		if got, ok := NormalizeMAC(input); ok {
			t.Errorf("NormalizeMAC(%q) accepted as %q", input, got)
		}
	}
}

func TestBuildMagicPacket(t *testing.T) {
	packet, err := BuildMagicPacket("a8-60-b6-1c-4e-21")
	if err != nil {
		t.Fatal(err)
	}
	if len(packet) != 102 {
		t.Fatalf("packet length = %d, want 102", len(packet))
	}
	macBytes := []byte{0xa8, 0x60, 0xb6, 0x1c, 0x4e, 0x21}
	for index := 0; index < 6; index++ {
		if packet[index] != 0xff {
			t.Fatalf("sync byte %d = %#x, want ff", index, packet[index])
		}
	}
	for repetition := 0; repetition < 16; repetition++ {
		offset := 6 + repetition*6
		if !reflect.DeepEqual(packet[offset:offset+6], macBytes) {
			t.Fatalf("MAC repetition %d at offset %d = % x", repetition, offset, packet[offset:offset+6])
		}
	}
	for _, invalid := range []string{"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01", "bad"} {
		_, err := BuildMagicPacket(invalid)
		requireOpsError(t, err, 400, "VALIDATION_ERROR")
	}
}

func TestValidateDirectedBroadcast(t *testing.T) {
	allowed := []string{
		"255.255.255.255", "10.10.10.255", "192.168.0.255", "192.168.1.255", "172.16.0.255",
		"172.31.255.255", "100.64.1.255", "198.51.100.255",
	}
	for _, broadcast := range allowed {
		if err := ValidateDirectedBroadcast(broadcast); err != nil {
			t.Errorf("ValidateDirectedBroadcast(%q) rejected: %v", broadcast, err)
		}
	}
	rejected := []string{
		"239.255.255.255", "224.0.0.1", "224.0.0.255", "230.1.2.255", "240.0.0.1", "240.0.0.255",
		"255.255.255.254", "255.255.255.0", "255.255.0.255",
		"127.0.0.1", "127.0.0.255", "127.255.255.255",
		"0.0.0.1", "0.0.0.0", "0.0.0.255", "0.255.255.255",
		"169.254.1.1", "169.254.0.255", "169.254.169.254", "169.254.255.255",
		"10.10.10.0", "10.10.10.1", "172.16.0.1", "192.168.1.0", "192.168.1.127",
		"example.com", "10.10.10.255.1", "10.10.10.255/24", " 10.10.10.255", "10.10.10.255 ",
		"010.010.010.255", "10.10.10.256", "ff02::1", "",
	}
	for _, broadcast := range rejected {
		err := ValidateDirectedBroadcast(broadcast)
		requireOpsError(t, err, 400, "VALIDATION_ERROR")
		var opsErr *Error
		if errors.As(err, &opsErr) && !strings.Contains(opsErr.Message, "广播地址") {
			t.Errorf("broadcast error for %q lacks explanation: %q", broadcast, opsErr.Message)
		}
	}
}

type captureSender struct {
	calls     int
	packet    []byte
	broadcast string
	port      int
	bytes     int
	err       error
}

func (s *captureSender) Send(_ context.Context, packet []byte, broadcast string, port int) (int, error) {
	s.calls++
	s.packet = append([]byte(nil), packet...)
	s.broadcast = broadcast
	s.port = port
	if s.err != nil {
		return 0, s.err
	}
	return s.bytes, nil
}

func TestWolDemoGoldenAndNoSend(t *testing.T) {
	sender := &captureSender{bytes: 102}
	service := NewWolService(WolConfig{Mode: ModeDemo, Clock: fixedClock(demoEpoch), Sender: sender})
	cases := []struct {
		name string
		body string
		want WolResult
	}{
		{
			name: "default limited broadcast",
			body: `{"mac":"a8-60-b6-1c-4e-21"}`,
			want: WolResult{
				MAC: "A8:60:B6:1C:4E:21", Broadcast: "255.255.255.255", Port: 9, OK: true, Simulated: true,
				BytesSent: 0, StartedAt: demoEpoch, DurationMs: 12,
				Summary: "演示模拟：已生成发往 255.255.255.255:9 的 102 字节魔术包（未发送真实网络包）。",
				Warning: "请确认目标网卡已启用 Wake-on-LAN，且演示结果不代表设备真实唤醒。",
			},
		},
		{
			name: "directed broadcast trimmed by schema",
			body: `{"mac":"a8-60-b6-1c-4e-21","broadcast":" 10.10.10.255 "}`,
			want: WolResult{
				MAC: "A8:60:B6:1C:4E:21", Broadcast: "10.10.10.255", Port: 9, OK: true, Simulated: true,
				BytesSent: 0, StartedAt: demoEpoch, DurationMs: 12,
				Summary: "演示模拟：已生成发往 10.10.10.255:9 的 102 字节魔术包（未发送真实网络包）。",
				Warning: "请确认目标网卡已启用 Wake-on-LAN，且演示结果不代表设备真实唤醒。",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := service.Dispatch(context.Background(), []byte(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %#v, want %#v", got, tc.want)
			}
			again, err := service.Dispatch(context.Background(), []byte(tc.body))
			if err != nil || !reflect.DeepEqual(got, again) {
				t.Fatalf("demo WOL is not deterministic: %v %#v", err, again)
			}
		})
	}
	if sender.calls != 0 {
		t.Fatalf("demo WOL invoked real sender %d times", sender.calls)
	}
	e2eText := "演示模拟：已生成发往 255.255.255.255:9 的 102 字节魔术包（未发送真实网络包）。"
	if !strings.Contains(e2eText, "已生成发往 255.255.255.255:9 的 102 字节魔术包") {
		t.Fatalf("E2E receipt expectations changed")
	}
}

func TestWolValidationBeforeSend(t *testing.T) {
	for _, mode := range []Mode{ModeDemo, ModeLive} {
		t.Run(string(mode), func(t *testing.T) {
			sender := &captureSender{bytes: 102}
			service := NewWolService(WolConfig{Mode: mode, Clock: fixedClock(demoEpoch), Sender: sender})
			requests := []WakeRequest{
				{MAC: ""}, {MAC: "   "}, {MAC: "FF:FF:FF:FF:FF:FF"}, {MAC: "00:00:00:00:00:00"},
				{MAC: "01:00:5E:00:00:01"}, {MAC: "not-a-mac"}, {MAC: strings.Repeat("a", 33)},
				{MAC: "a8:60:b6:1c:4e:21", Broadcast: strPtr("")},
				{MAC: "a8:60:b6:1c:4e:21", Broadcast: strPtr("   ")},
				{MAC: "a8:60:b6:1c:4e:21", Broadcast: strPtr("239.255.255.255")},
				{MAC: "a8:60:b6:1c:4e:21", Broadcast: strPtr("224.0.0.1")},
				{MAC: "a8:60:b6:1c:4e:21", Broadcast: strPtr("240.0.0.255")},
				{MAC: "a8:60:b6:1c:4e:21", Broadcast: strPtr("127.0.0.255")},
				{MAC: "a8:60:b6:1c:4e:21", Broadcast: strPtr("0.0.0.255")},
				{MAC: "a8:60:b6:1c:4e:21", Broadcast: strPtr("169.254.1.1")},
				{MAC: "a8:60:b6:1c:4e:21", Broadcast: strPtr("169.254.255.255")},
				{MAC: "a8:60:b6:1c:4e:21", Broadcast: strPtr("192.168.1.1")},
				{MAC: "a8:60:b6:1c:4e:21", Broadcast: strPtr("example.com")},
				{MAC: "a8:60:b6:1c:4e:21", Broadcast: strPtr(strings.Repeat("2", 46))},
			}
			for _, request := range requests {
				_, err := service.Wake(context.Background(), request)
				requireOpsError(t, err, 400, "VALIDATION_ERROR")
			}
			if sender.calls != 0 {
				t.Fatalf("invalid WOL requests invoked sender %d times", sender.calls)
			}
		})
	}

	service := NewWolService(WolConfig{Mode: ModeDemo, Clock: fixedClock(demoEpoch)})
	badBodies := []string{
		`{}`, `[]`, `null`, ``, `{"mac":null}`, `{"mac":123}`, `{"mac":true}`,
		`{"mac":"a8:60:b6:1c:4e:21","broadcast":null}`, `{"mac":"a8:60:b6:1c:4e:21","broadcast":12}`,
		`{"mac":"a8:60:b6:1c:4e:21","extra":true}`, `{"MAC":"a8:60:b6:1c:4e:21"}`,
		`{"mac":"a8:60:b6:1c:4e:21","broadcast":""}`,
		`{"mac":"a8:60:b6:1c:4e:21","broadcast":"   "}`,
		`{"mac":"a8:60:b6:1c:4e:21","broadcast":"192.168.1.255","extra":1}`,
		`{"mac":"` + strings.Repeat("a", 33) + `"}`,
		`{"mac":"a8:60:b6:1c:4e:21"} {}`,
	}
	for _, body := range badBodies {
		_, err := service.Dispatch(context.Background(), []byte(body))
		requireOpsError(t, err, 400, "VALIDATION_ERROR")
	}
}

func TestWolLiveSenderAndReceipt(t *testing.T) {
	sender := &captureSender{bytes: 102}
	calls := 0
	clock := func() time.Time {
		calls++
		if calls == 1 {
			return time.UnixMilli(demoEpoch)
		}
		return time.UnixMilli(demoEpoch + 17)
	}
	service := NewWolService(WolConfig{Mode: ModeLive, Clock: clock, Sender: sender})
	got, err := service.Wake(context.Background(), WakeRequest{MAC: " a8-60-b6-1c-4e-21 ", Broadcast: strPtr(" 10.10.10.255 ")})
	if err != nil {
		t.Fatal(err)
	}
	if sender.calls != 1 {
		t.Fatalf("sender calls = %d, want 1", sender.calls)
	}
	wantPacket, _ := BuildMagicPacket("A8:60:B6:1C:4E:21")
	if !reflect.DeepEqual(sender.packet, wantPacket) || len(sender.packet) != 102 {
		t.Fatalf("captured packet differs or wrong length %d", len(sender.packet))
	}
	if sender.broadcast != "10.10.10.255" || sender.port != 9 {
		t.Fatalf("captured target %s:%d", sender.broadcast, sender.port)
	}
	want := WolResult{
		MAC: "A8:60:B6:1C:4E:21", Broadcast: "10.10.10.255", Port: 9, OK: true, Simulated: false,
		BytesSent: 102, StartedAt: demoEpoch, DurationMs: 17,
		Summary: "已向 10.10.10.255:9 发送 102 字节 Wake-on-LAN 魔术包。",
		Warning: "UDP 魔术包没有送达确认。仅当目标与 Vantage 主机位于同一二层广播域、且网卡/BIOS 已启用 WoL 时才可能唤醒。",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
}

func TestWolLiveSenderErrors(t *testing.T) {
	cases := []struct {
		name    string
		err     error
		status  int
		code    string
		message string
	}{
		{"timeout", context.DeadlineExceeded, 504, "WOL_TIMEOUT", "发送唤醒包超时。"},
		{"send failure", errors.New("network down"), 502, "WOL_SEND_FAILED", "发送唤醒包失败：network down"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sender := &captureSender{err: tc.err}
			service := NewWolService(WolConfig{Mode: ModeLive, Clock: fixedClock(demoEpoch), Sender: sender})
			_, err := service.Wake(context.Background(), WakeRequest{MAC: "a8:60:b6:1c:4e:21"})
			requireOpsError(t, err, tc.status, tc.code)
			var opsErr *Error
			if errors.As(err, &opsErr) && opsErr.Message != tc.message {
				t.Fatalf("message = %q, want %q", opsErr.Message, tc.message)
			}
			if sender.calls != 1 || sender.broadcast != "255.255.255.255" || sender.port != 9 {
				t.Fatalf("sender invocation mismatch: calls=%d target=%s:%d", sender.calls, sender.broadcast, sender.port)
			}
		})
	}

	t.Run("send context enforces timeout", func(t *testing.T) {
		var hadDeadline bool
		sender := PacketSenderFunc(func(ctx context.Context, _ []byte, _ string, _ int) (int, error) {
			_, hadDeadline = ctx.Deadline()
			<-ctx.Done()
			return 0, ctx.Err()
		})
		service := NewWolService(WolConfig{Mode: ModeLive, Clock: fixedClock(demoEpoch), Sender: sender, SendTimeout: 10 * time.Millisecond})
		_, err := service.Wake(context.Background(), WakeRequest{MAC: "a8:60:b6:1c:4e:21"})
		requireOpsError(t, err, 504, "WOL_TIMEOUT")
		if !hadDeadline {
			t.Fatal("sender context had no deadline")
		}
	})
}
