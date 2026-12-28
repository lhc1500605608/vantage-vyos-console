package telemetry

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"
)

const (
	netFlowV5HeaderSize     = 24
	netFlowV5RecordSize     = 48
	netFlowV5MaxRecords     = 100
	maxNetFlowRecordsPerSec = 1000
)

// NetFlowV5Record is one parsed 48-byte NetFlow v5 flow record.
type NetFlowV5Record struct {
	SrcIP      string
	DstIP      string
	SrcPort    int
	DstPort    int
	Protocol   string
	Octets     uint32
	Packets    uint32
	Timestamp  int64
	DurationMs int64
}

func ipv4String(value uint32) string {
	return strconv.Itoa(int(value>>24)) + "." +
		strconv.Itoa(int((value>>16)&0xff)) + "." +
		strconv.Itoa(int((value>>8)&0xff)) + "." +
		strconv.Itoa(int(value&0xff))
}

// ParseNetFlowV5 parses an RFC-compatible NetFlow v5 packet (24-byte header,
// 48-byte records). Trailing bytes beyond the declared records are ignored.
func ParseNetFlowV5(packet []byte) ([]NetFlowV5Record, error) {
	if len(packet) < netFlowV5HeaderSize {
		return nil, errors.New("NetFlow v5 数据包过短。")
	}
	version := binary.BigEndian.Uint16(packet[0:2])
	if version != 5 {
		return nil, fmt.Errorf("不支持的 NetFlow 版本：%d", version)
	}
	count := int(binary.BigEndian.Uint16(packet[2:4]))
	if count < 1 || count > netFlowV5MaxRecords {
		return nil, errors.New("NetFlow v5 记录数量无效。")
	}
	if len(packet) < netFlowV5HeaderSize+count*netFlowV5RecordSize {
		return nil, errors.New("NetFlow v5 数据包被截断。")
	}
	unixSecs := binary.BigEndian.Uint32(packet[8:12])
	unixNsecs := binary.BigEndian.Uint32(packet[12:16])
	baseTs := int64(unixSecs)*1000 + int64(unixNsecs/1_000_000)
	records := make([]NetFlowV5Record, 0, count)
	for i := 0; i < count; i++ {
		offset := netFlowV5HeaderSize + i*netFlowV5RecordSize
		srcIP := ipv4String(binary.BigEndian.Uint32(packet[offset : offset+4]))
		dstIP := ipv4String(binary.BigEndian.Uint32(packet[offset+4 : offset+8]))
		packets := binary.BigEndian.Uint32(packet[offset+16 : offset+20])
		octets := binary.BigEndian.Uint32(packet[offset+20 : offset+24])
		first := binary.BigEndian.Uint32(packet[offset+24 : offset+28])
		last := binary.BigEndian.Uint32(packet[offset+28 : offset+32])
		srcPort := int(binary.BigEndian.Uint16(packet[offset+32 : offset+34]))
		dstPort := int(binary.BigEndian.Uint16(packet[offset+34 : offset+36]))
		protocolNumber := packet[offset+38]
		protocol := ProtocolOther
		switch protocolNumber {
		case 1:
			protocol = ProtocolICMP
		case 6:
			protocol = ProtocolTCP
		case 17:
			protocol = ProtocolUDP
		}
		var duration int64
		if last >= first {
			duration = int64(last - first)
		}
		records = append(records, NetFlowV5Record{
			SrcIP:      srcIP,
			DstIP:      dstIP,
			SrcPort:    srcPort,
			DstPort:    dstPort,
			Protocol:   protocol,
			Octets:     octets,
			Packets:    packets,
			Timestamp:  baseTs,
			DurationMs: duration,
		})
	}
	return records, nil
}

type portApp struct {
	app      string
	category string
}

var portApps = map[int]portApp{
	22:    {app: "SSH 管理", category: "网络基础"},
	53:    {app: "DNS 查询", category: "网络基础"},
	67:    {app: "DHCP", category: "网络基础"},
	80:    {app: "HTTP 浏览", category: "网页浏览"},
	123:   {app: "NTP 时间同步", category: "网络基础"},
	443:   {app: "HTTPS 加密流量", category: "网页浏览"},
	445:   {app: "SMB 文件共享", category: "网络基础"},
	993:   {app: "IMAPS 邮件", category: "办公协作"},
	3389:  {app: "RDP 远程桌面", category: "远程访问"},
	51820: {app: "WireGuard", category: "安全隧道"},
	8443:  {app: "HTTPS 备用端口", category: "网页浏览"},
}

// ClassifyByPort maps an L4 protocol and destination port to the same
// default application/category labels as the Node collector.
func ClassifyByPort(protocol string, dstPort int) (app, category string) {
	if known, ok := portApps[dstPort]; ok {
		return known.app, known.category
	}
	if protocol == ProtocolICMP {
		return "ICMP 探测", "网络基础"
	}
	if protocol == ProtocolUDP && dstPort >= 1024 {
		return "UDP 加密/实时流量", "其他"
	}
	return "未知 TCP 流量", "其他"
}

// NormalizeNetFlowV5 converts a parsed record into an insertable flow. NetFlow
// v5 counters are unidirectional and do not identify WAN direction, so octets
// are recorded as download bytes and upload bytes stay zero.
func NormalizeNetFlowV5(record NetFlowV5Record) FlowInsert {
	app, category := ClassifyByPort(record.Protocol, record.DstPort)
	return FlowInsert{
		Ts:            record.Timestamp,
		ClientID:      nil,
		ClientName:    record.SrcIP,
		SrcIP:         record.SrcIP,
		SrcPort:       record.SrcPort,
		DstIP:         record.DstIP,
		DstPort:       record.DstPort,
		Protocol:      record.Protocol,
		Domain:        nil,
		App:           app,
		Category:      category,
		UploadBytes:   0,
		DownloadBytes: int64(record.Octets),
		Packets:       int64(record.Packets),
		DurationMs:    record.DurationMs,
		Action:        ActionAllow,
		Risk:          RiskLow,
	}
}

// IsAcceptableNetFlowTimestamp rejects timestamps more than five minutes in
// the future or older than 366 days.
func IsAcceptableNetFlowTimestamp(timestamp int64, now time.Time) bool {
	nowMs := now.UnixMilli()
	return timestamp <= nowMs+futureSkewMs && timestamp >= nowMs-maxAgeMs
}

// NetFlowCollectorOptions configures the UDP v5 collector.
type NetFlowCollectorOptions struct {
	Host           string
	Port           int
	AllowedSources []string
	OnRecords      func([]FlowInsert)
	OnError        func(error)
}

// NetFlowCollector is a running UDP NetFlow v5 listener.
type NetFlowCollector struct {
	conn      *net.UDPConn
	allowed   map[string]struct{}
	onRecords func([]FlowInsert)
	onError   func(error)
	closed    chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

// StartNetFlowCollector binds the UDP socket and starts reading datagrams. A
// bind failure is returned synchronously. Datagrams from sources outside a
// non-empty allowlist are dropped.
func StartNetFlowCollector(options NetFlowCollectorOptions) (*NetFlowCollector, error) {
	host := options.Host
	if host == "" {
		host = DefaultNetFlowHost
	}
	addr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(host, strconv.Itoa(options.Port)))
	if err != nil {
		return nil, fmt.Errorf("NetFlow 监听地址无效：%w", err)
	}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return nil, err
	}
	allowed := make(map[string]struct{}, len(options.AllowedSources))
	for _, source := range options.AllowedSources {
		allowed[source] = struct{}{}
	}
	collector := &NetFlowCollector{
		conn:      conn,
		allowed:   allowed,
		onRecords: options.OnRecords,
		onError:   options.OnError,
		closed:    make(chan struct{}),
	}
	collector.wg.Add(1)
	go collector.readLoop()
	return collector, nil
}

// Addr returns the bound UDP address (useful when Port 0 was requested).
func (c *NetFlowCollector) Addr() *net.UDPAddr {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.LocalAddr().(*net.UDPAddr)
}

func (c *NetFlowCollector) reportError(err error) {
	if err == nil || c.onError == nil {
		return
	}
	defer func() { _ = recover() }()
	c.onError(err)
}

func (c *NetFlowCollector) emit(flows []FlowInsert) {
	if len(flows) == 0 || c.onRecords == nil {
		return
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			c.reportError(fmt.Errorf("NetFlow 记录回调失败：%v", recovered))
		}
	}()
	c.onRecords(flows)
}

func (c *NetFlowCollector) readLoop() {
	defer c.wg.Done()
	buffer := make([]byte, 65535)
	var windowStart int64
	admitted := 0
	for {
		n, remote, err := c.conn.ReadFromUDP(buffer)
		if err != nil {
			select {
			case <-c.closed:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			c.reportError(err)
			continue
		}
		if len(c.allowed) > 0 {
			if _, ok := c.allowed[remote.IP.String()]; !ok {
				continue
			}
		}
		records, err := ParseNetFlowV5(buffer[:n])
		if err != nil {
			c.reportError(err)
			continue
		}
		now := time.Now()
		nowMs := now.UnixMilli()
		if nowMs-windowStart >= 1000 {
			windowStart = nowMs
			admitted = 0
		}
		budget := maxNetFlowRecordsPerSec - admitted
		if budget <= 0 {
			continue
		}
		batch := records
		if len(batch) > budget {
			batch = batch[:budget]
		}
		admitted += len(batch)
		usable := make([]FlowInsert, 0, len(batch))
		for _, record := range batch {
			if IsAcceptableNetFlowTimestamp(record.Timestamp, now) {
				usable = append(usable, NormalizeNetFlowV5(record))
			}
		}
		c.emit(usable)
	}
}

// Close stops the read loop and closes the UDP socket.
func (c *NetFlowCollector) Close() error {
	if c == nil {
		return nil
	}
	c.closeOnce.Do(func() {
		close(c.closed)
		if c.conn != nil {
			_ = c.conn.Close()
		}
	})
	c.wg.Wait()
	return nil
}
