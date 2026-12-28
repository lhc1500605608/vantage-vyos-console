package telemetry

import (
	"encoding/binary"
	"net"
	"reflect"
	"testing"
	"time"
)

type testNFRecord struct {
	src, dst         uint32
	packets, octets  uint32
	first, last      uint32
	srcPort, dstPort uint16
	protocol         uint8
}

func buildNetFlowV5Packet(version uint16, unixSecs, unixNsecs uint32, countOverride int, records []testNFRecord) []byte {
	packet := make([]byte, netFlowV5HeaderSize+len(records)*netFlowV5RecordSize)
	binary.BigEndian.PutUint16(packet[0:2], version)
	count := len(records)
	if countOverride >= 0 {
		count = countOverride
	}
	binary.BigEndian.PutUint16(packet[2:4], uint16(count))
	binary.BigEndian.PutUint32(packet[4:8], 123456)
	binary.BigEndian.PutUint32(packet[8:12], unixSecs)
	binary.BigEndian.PutUint32(packet[12:16], unixNsecs)
	for i, record := range records {
		offset := netFlowV5HeaderSize + i*netFlowV5RecordSize
		binary.BigEndian.PutUint32(packet[offset:offset+4], record.src)
		binary.BigEndian.PutUint32(packet[offset+4:offset+8], record.dst)
		binary.BigEndian.PutUint32(packet[offset+16:offset+20], record.packets)
		binary.BigEndian.PutUint32(packet[offset+20:offset+24], record.octets)
		binary.BigEndian.PutUint32(packet[offset+24:offset+28], record.first)
		binary.BigEndian.PutUint32(packet[offset+28:offset+32], record.last)
		binary.BigEndian.PutUint16(packet[offset+32:offset+34], record.srcPort)
		binary.BigEndian.PutUint16(packet[offset+34:offset+36], record.dstPort)
		packet[offset+38] = record.protocol
	}
	return packet
}

func TestParseNetFlowV5(t *testing.T) {
	records := []testNFRecord{
		{src: 0xC000020A, dst: 0xC6336407, packets: 10, octets: 1500, first: 1000, last: 3500, srcPort: 54321, dstPort: 443, protocol: 6},
		{src: 0x0A000005, dst: 0x0A000001, packets: 2, octets: 300, first: 500, last: 540, srcPort: 53000, dstPort: 53, protocol: 17},
		{src: 0xFFFFFFFF, dst: 0x00000000, packets: 1, octets: 64, first: 900, last: 100, srcPort: 0, dstPort: 0, protocol: 1},
		{src: 0x01020304, dst: 0x05060708, packets: 3, octets: 200, first: 10, last: 10, srcPort: 1234, dstPort: 9999, protocol: 47},
	}
	packet := buildNetFlowV5Packet(5, 1_750_000_000, 123_456_789, -1, records)
	got, err := ParseNetFlowV5(packet)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(got) != 4 {
		t.Fatalf("len=%d, want 4", len(got))
	}
	const baseTs = int64(1_750_000_000_123)
	want := []NetFlowV5Record{
		{SrcIP: "192.0.2.10", DstIP: "198.51.100.7", SrcPort: 54321, DstPort: 443, Protocol: ProtocolTCP, Octets: 1500, Packets: 10, Timestamp: baseTs, DurationMs: 2500},
		{SrcIP: "10.0.0.5", DstIP: "10.0.0.1", SrcPort: 53000, DstPort: 53, Protocol: ProtocolUDP, Octets: 300, Packets: 2, Timestamp: baseTs, DurationMs: 40},
		{SrcIP: "255.255.255.255", DstIP: "0.0.0.0", SrcPort: 0, DstPort: 0, Protocol: ProtocolICMP, Octets: 64, Packets: 1, Timestamp: baseTs, DurationMs: 0},
		{SrcIP: "1.2.3.4", DstIP: "5.6.7.8", SrcPort: 1234, DstPort: 9999, Protocol: ProtocolOther, Octets: 200, Packets: 3, Timestamp: baseTs, DurationMs: 0},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parsed records mismatch:\n got %+v\nwant %+v", got, want)
	}
	// Trailing padding is ignored.
	padded := append(append([]byte{}, packet...), 0xde, 0xad, 0xbe, 0xef)
	again, err := ParseNetFlowV5(padded)
	if err != nil || !reflect.DeepEqual(again, want) {
		t.Errorf("padding should be ignored: %v", err)
	}
	// Nanosecond truncation to milliseconds.
	nsPacket := buildNetFlowV5Packet(5, 1_750_000_000, 999_999_999, -1, records[:1])
	nsParsed, err := ParseNetFlowV5(nsPacket)
	if err != nil || nsParsed[0].Timestamp != 1_750_000_000_999 {
		t.Errorf("nsec conversion wrong: %+v %v", nsParsed, err)
	}
}

func TestParseNetFlowV5RejectsMalformedPackets(t *testing.T) {
	valid := []testNFRecord{{src: 1, dst: 2, packets: 1, octets: 1, srcPort: 1, dstPort: 2, protocol: 6}}
	cases := map[string][]byte{
		"too short":        make([]byte, 23),
		"wrong version":    buildNetFlowV5Packet(9, 1, 0, -1, valid),
		"zero records":     buildNetFlowV5Packet(5, 1, 0, -1, nil),
		"too many records": buildNetFlowV5Packet(5, 1, 0, 101, nil),
		"truncated":        buildNetFlowV5Packet(5, 1, 0, 2, valid),
	}
	for name, packet := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseNetFlowV5(packet); err == nil {
				t.Fatal("expected error")
			}
		})
	}
	// A valid maximum-size packet is accepted.
	hundred := make([]testNFRecord, 100)
	for i := range hundred {
		hundred[i] = valid[0]
	}
	parsed, err := ParseNetFlowV5(buildNetFlowV5Packet(5, 1, 0, -1, hundred))
	if err != nil || len(parsed) != 100 {
		t.Fatalf("100-record packet: len=%d err=%v", len(parsed), err)
	}
}

func TestClassifyByPort(t *testing.T) {
	cases := []struct {
		protocol string
		port     int
		app      string
		category string
	}{
		{"TCP", 22, "SSH 管理", "网络基础"},
		{"TCP", 53, "DNS 查询", "网络基础"},
		{"UDP", 67, "DHCP", "网络基础"},
		{"TCP", 80, "HTTP 浏览", "网页浏览"},
		{"UDP", 123, "NTP 时间同步", "网络基础"},
		{"TCP", 443, "HTTPS 加密流量", "网页浏览"},
		{"TCP", 445, "SMB 文件共享", "网络基础"},
		{"TCP", 993, "IMAPS 邮件", "办公协作"},
		{"TCP", 3389, "RDP 远程桌面", "远程访问"},
		{"UDP", 51820, "WireGuard", "安全隧道"},
		{"TCP", 8443, "HTTPS 备用端口", "网页浏览"},
		{"ICMP", 5000, "ICMP 探测", "网络基础"},
		{"UDP", 9999, "UDP 加密/实时流量", "其他"},
		{"TCP", 9999, "未知 TCP 流量", "其他"},
		{"OTHER", 9999, "未知 TCP 流量", "其他"},
		{"ICMP", 443, "HTTPS 加密流量", "网页浏览"},
		{"OTHER", 443, "HTTPS 加密流量", "网页浏览"},
	}
	for _, tc := range cases {
		app, category := ClassifyByPort(tc.protocol, tc.port)
		if app != tc.app || category != tc.category {
			t.Errorf("ClassifyByPort(%s,%d)=%s/%s, want %s/%s", tc.protocol, tc.port, app, category, tc.app, tc.category)
		}
	}
}

func TestNormalizeNetFlowV5(t *testing.T) {
	record := NetFlowV5Record{
		SrcIP: "192.0.2.10", DstIP: "198.51.100.7", SrcPort: 54321, DstPort: 443,
		Protocol: ProtocolTCP, Octets: 1500, Packets: 10, Timestamp: 1_750_000_000_000, DurationMs: 2500,
	}
	want := FlowInsert{
		Ts: 1_750_000_000_000, ClientID: nil, ClientName: "192.0.2.10", SrcIP: "192.0.2.10", SrcPort: 54321,
		DstIP: "198.51.100.7", DstPort: 443, Protocol: ProtocolTCP, Domain: nil, App: "HTTPS 加密流量", Category: "网页浏览",
		UploadBytes: 0, DownloadBytes: 1500, Packets: 10, DurationMs: 2500, Action: ActionAllow, Risk: RiskLow,
		RiskReason: nil, Rule: nil, Country: nil, ASN: nil,
	}
	if got := NormalizeNetFlowV5(record); !reflect.DeepEqual(got, want) {
		t.Fatalf("normalize mismatch:\n got %+v\nwant %+v", got, want)
	}
	if got := NormalizeNetFlowV5(NetFlowV5Record{Protocol: ProtocolUDP, DstPort: 9999, Octets: 9, Packets: 1}); got.App != "UDP 加密/实时流量" || got.UploadBytes != 0 || got.DownloadBytes != 9 {
		t.Errorf("UDP classification/normalization wrong: %+v", got)
	}
}

func TestIsAcceptableNetFlowTimestamp(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()
	cases := []struct {
		ts   int64
		want bool
	}{
		{nowMs, true},
		{nowMs + 300_000, true},
		{nowMs + 300_001, false},
		{nowMs - 366*86_400_000, true},
		{nowMs - 366*86_400_000 - 1, false},
		{0, false},
	}
	for _, tc := range cases {
		if got := IsAcceptableNetFlowTimestamp(tc.ts, now); got != tc.want {
			t.Errorf("IsAcceptableNetFlowTimestamp(%d)=%v, want %v", tc.ts, got, tc.want)
		}
	}
}

func startTestCollector(t *testing.T, allowed []string) (*NetFlowCollector, chan []FlowInsert, chan error) {
	t.Helper()
	recordsCh := make(chan []FlowInsert, 8)
	errCh := make(chan error, 8)
	collector, err := StartNetFlowCollector(NetFlowCollectorOptions{
		Host:           "127.0.0.1",
		Port:           0,
		AllowedSources: allowed,
		OnRecords:      func(flows []FlowInsert) { recordsCh <- flows },
		OnError:        func(err error) { errCh <- err },
	})
	if err != nil {
		t.Fatalf("start collector: %v", err)
	}
	t.Cleanup(func() { _ = collector.Close() })
	return collector, recordsCh, errCh
}

func sendUDP(t *testing.T, collector *NetFlowCollector, payload []byte) {
	t.Helper()
	conn, err := net.DialUDP("udp4", nil, collector.Addr())
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write udp: %v", err)
	}
}

func TestNetFlowCollectorReceivesAndNormalizes(t *testing.T) {
	collector, recordsCh, errCh := startTestCollector(t, []string{"127.0.0.1"})
	if collector.Addr() == nil || collector.Addr().Port == 0 {
		t.Fatalf("collector addr invalid: %v", collector.Addr())
	}
	nowSecs := uint32(time.Now().Unix())
	packet := buildNetFlowV5Packet(5, nowSecs, 500_000_000, -1, []testNFRecord{
		{src: 0x0A000005, dst: 0xC6336407, packets: 7, octets: 5000, first: 100, last: 2600, srcPort: 40000, dstPort: 443, protocol: 6},
	})
	sendUDP(t, collector, packet)
	select {
	case flows := <-recordsCh:
		if len(flows) != 1 {
			t.Fatalf("got %d flows, want 1", len(flows))
		}
		got := flows[0]
		want := FlowInsert{
			Ts: int64(nowSecs)*1000 + 500, ClientID: nil, ClientName: "10.0.0.5", SrcIP: "10.0.0.5", SrcPort: 40000,
			DstIP: "198.51.100.7", DstPort: 443, Protocol: ProtocolTCP, Domain: nil, App: "HTTPS 加密流量", Category: "网页浏览",
			UploadBytes: 0, DownloadBytes: 5000, Packets: 7, DurationMs: 2500, Action: ActionAllow, Risk: RiskLow,
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("normalized collector flow mismatch:\n got %+v\nwant %+v", got, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for collector records")
	}

	// Malformed datagrams are reported through OnError and do not kill the loop.
	sendUDP(t, collector, []byte{0x00, 0x01, 0x02})
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("expected non-nil parse error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for parse error callback")
	}
	// A later valid packet is still processed.
	sendUDP(t, collector, packet)
	select {
	case flows := <-recordsCh:
		if len(flows) != 1 {
			t.Fatalf("got %d flows after error, want 1", len(flows))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("collector stopped processing after malformed packet")
	}
	// Timestamps older than a year are parsed but dropped.
	staleSecs := uint32(time.Now().Add(-400 * 24 * time.Hour).Unix())
	stale := buildNetFlowV5Packet(5, staleSecs, 0, -1, []testNFRecord{
		{src: 0x0A000005, dst: 0xC6336407, packets: 1, octets: 1, srcPort: 1, dstPort: 443, protocol: 6},
	})
	sendUDP(t, collector, stale)
	select {
	case flows := <-recordsCh:
		t.Fatalf("stale flow should be dropped, got %+v", flows)
	case <-time.After(250 * time.Millisecond):
	}
	if err := collector.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := collector.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
}

func TestNetFlowCollectorDropsDisallowedSources(t *testing.T) {
	collector, recordsCh, errCh := startTestCollector(t, []string{"192.0.2.99"})
	nowSecs := uint32(time.Now().Unix())
	packet := buildNetFlowV5Packet(5, nowSecs, 0, -1, []testNFRecord{
		{src: 0x0A000005, dst: 0xC6336407, packets: 1, octets: 100, srcPort: 40000, dstPort: 443, protocol: 6},
	})
	sendUDP(t, collector, packet)
	select {
	case flows := <-recordsCh:
		t.Fatalf("disallowed source should be dropped, got %+v", flows)
	case err := <-errCh:
		t.Fatalf("disallowed datagram should be silently dropped, got error %v", err)
	case <-time.After(300 * time.Millisecond):
	}
}
