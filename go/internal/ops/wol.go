package ops

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	wolPort              = 9
	wolMagicPacketLength = 102
	defaultWOLTimeout    = 3 * time.Second
)

// PacketSender sends a Wake-on-LAN magic packet and reports the UDP payload bytes handed off.
type PacketSender interface {
	Send(ctx context.Context, packet []byte, broadcast string, port int) (int, error)
}

type PacketSenderFunc func(ctx context.Context, packet []byte, broadcast string, port int) (int, error)

func (f PacketSenderFunc) Send(ctx context.Context, packet []byte, broadcast string, port int) (int, error) {
	return f(ctx, packet, broadcast, port)
}

// UDPBroadcastSender enables SO_BROADCAST on an ephemeral UDP4 socket and sends one datagram.
type UDPBroadcastSender struct{}

func (UDPBroadcastSender) Send(ctx context.Context, packet []byte, broadcast string, port int) (int, error) {
	ip := net.ParseIP(broadcast).To4()
	if ip == nil {
		return 0, errors.New("invalid IPv4 broadcast address")
	}
	conn, err := listenBroadcastUDP()
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetWriteDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetWriteDeadline(time.Now()) })
	defer stop()
	written, err := conn.WriteToUDP(packet, &net.UDPAddr{IP: ip, Port: port})
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return written, ctxErr
		}
		return written, err
	}
	return written, nil
}

type WolConfig struct {
	Mode        Mode
	Clock       func() time.Time
	Sender      PacketSender
	SendTimeout time.Duration
}

type WolService struct {
	mode        Mode
	clock       func() time.Time
	sender      PacketSender
	sendTimeout time.Duration
}

func NewWolService(cfg WolConfig) *WolService {
	mode := cfg.Mode
	if mode != ModeDemo {
		mode = ModeLive
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	sender := cfg.Sender
	if sender == nil {
		sender = UDPBroadcastSender{}
	}
	timeout := cfg.SendTimeout
	if timeout <= 0 {
		timeout = defaultWOLTimeout
	}
	return &WolService{mode: mode, clock: clock, sender: sender, sendTimeout: timeout}
}

type WakeRequest struct {
	MAC       string
	Broadcast *string
}

func decodeWakeRequest(data []byte) (WakeRequest, error) {
	object, err := decodeObject(data)
	if err != nil {
		return WakeRequest{}, err
	}
	if err := rejectUnknown(object, "mac", "broadcast"); err != nil {
		return WakeRequest{}, err
	}
	mac, err := decodeStringField(object["mac"], "请输入目标网卡 MAC 地址。")
	if err != nil {
		return WakeRequest{}, err
	}
	request := WakeRequest{MAC: mac}
	if raw, ok := object["broadcast"]; ok {
		value, err := decodeStringField(raw, "广播地址必须是字符串。")
		if err != nil {
			return WakeRequest{}, err
		}
		request.Broadcast = &value
	}
	return request, nil
}

// BuildMagicPacket builds the standard 102-byte payload: 6×0xFF then the MAC repeated 16 times.
func BuildMagicPacket(mac string) ([]byte, error) {
	normalized, ok := NormalizeMAC(mac)
	if !ok {
		return nil, validationError("MAC 地址无效：需要非零、非广播的单播 MAC。")
	}
	parts := strings.Split(normalized, ":")
	macBytes := make([]byte, 6)
	for index, part := range parts {
		value, err := strconv.ParseUint(part, 16, 8)
		if err != nil {
			return nil, validationError("MAC 地址无效：需要非零、非广播的单播 MAC。")
		}
		macBytes[index] = byte(value)
	}
	packet := make([]byte, wolMagicPacketLength)
	for index := 0; index < 6; index++ {
		packet[index] = 0xff
	}
	for repetition := 0; repetition < 16; repetition++ {
		copy(packet[6+repetition*6:], macBytes)
	}
	return packet, nil
}

// Dispatch strictly decodes a JSON wake request and sends (or simulates) the magic packet.
func (s *WolService) Dispatch(ctx context.Context, body []byte) (WolResult, error) {
	request, err := decodeWakeRequest(body)
	if err != nil {
		return WolResult{}, err
	}
	return s.Wake(ctx, request)
}

func (s *WolService) Wake(ctx context.Context, req WakeRequest) (WolResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	macInput := strings.TrimSpace(req.MAC)
	if macInput == "" {
		return WolResult{}, validationError("请输入目标网卡 MAC 地址。")
	}
	if len(macInput) > 32 {
		return WolResult{}, validationError("MAC 地址长度不能超过 32 个字符。")
	}
	mac, ok := NormalizeMAC(macInput)
	if !ok {
		return WolResult{}, validationError("MAC 地址无效：需要非零、非广播的单播 MAC。")
	}
	broadcast := "255.255.255.255"
	if req.Broadcast != nil {
		broadcast = strings.TrimSpace(*req.Broadcast)
		if len(broadcast) > 45 {
			return WolResult{}, validationError("广播地址长度不能超过 45 个字符。")
		}
	}
	if err := ValidateDirectedBroadcast(broadcast); err != nil {
		return WolResult{}, err
	}
	startedAt := s.clock().UnixMilli()
	if s.mode == ModeDemo {
		return WolResult{
			MAC:        mac,
			Broadcast:  broadcast,
			Port:       wolPort,
			OK:         true,
			Simulated:  true,
			BytesSent:  0,
			StartedAt:  startedAt,
			DurationMs: 12,
			Summary:    "演示模拟：已生成发往 " + broadcast + ":9 的 102 字节魔术包（未发送真实网络包）。",
			Warning:    "请确认目标网卡已启用 Wake-on-LAN，且演示结果不代表设备真实唤醒。",
		}, nil
	}
	packet, err := BuildMagicPacket(mac)
	if err != nil {
		return WolResult{}, err
	}
	sendCtx, cancel := context.WithTimeout(ctx, s.sendTimeout)
	defer cancel()
	bytesSent, sendErr := s.sender.Send(sendCtx, packet, broadcast, wolPort)
	if sendErr != nil {
		if errors.Is(sendErr, context.DeadlineExceeded) || errors.Is(sendCtx.Err(), context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return WolResult{}, &Error{Status: 504, Code: "WOL_TIMEOUT", Message: "发送唤醒包超时。"}
		}
		return WolResult{}, &Error{Status: 502, Code: "WOL_SEND_FAILED", Message: "发送唤醒包失败：" + sendErr.Error()}
	}
	return WolResult{
		MAC:        mac,
		Broadcast:  broadcast,
		Port:       wolPort,
		OK:         true,
		Simulated:  false,
		BytesSent:  bytesSent,
		StartedAt:  startedAt,
		DurationMs: float64(s.clock().UnixMilli() - startedAt),
		Summary:    "已向 " + broadcast + ":9 发送 " + strconv.Itoa(bytesSent) + " 字节 Wake-on-LAN 魔术包。",
		Warning:    "UDP 魔术包没有送达确认。仅当目标与 Vantage 主机位于同一二层广播域、且网卡/BIOS 已启用 WoL 时才可能唤醒。",
	}, nil
}
