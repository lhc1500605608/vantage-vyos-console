//go:build linux

package vyos

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

type PingResult struct {
	Host      string
	Address   string
	Sent      int
	Received  int
	RTTs      []time.Duration
	Min       time.Duration
	Avg       time.Duration
	Max       time.Duration
	LostCount int
}

// PingHost sends native ICMP echo requests. It prefers a raw socket (guardd is
// root) and falls back to Linux unprivileged ping sockets for the non-root ctl.
func PingHost(ctx context.Context, host string, count int, timeout time.Duration) (PingResult, error) {
	if count < 1 || count > 10 {
		count = 1
	}
	if timeout <= 0 {
		timeout = time.Second
	}
	result := PingResult{Host: host}
	ip := net.ParseIP(host)
	var ip4 net.IP
	if ip != nil {
		ip4 = ip.To4()
		if ip4 == nil {
			return result, errors.New("native ping currently supports IPv4 targets only")
		}
	} else {
		addrs, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
		if err != nil || len(addrs) == 0 {
			if err == nil {
				err = errors.New("no IPv4 address")
			}
			return result, fmt.Errorf("resolve %s: %w", host, err)
		}
		ip4 = addrs[0].To4()
		if ip4 == nil {
			return result, errors.New("resolved address is not IPv4")
		}
	}
	result.Address = ip4.String()
	conn, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	rawSocket := err == nil
	if err != nil {
		conn, err = icmp.ListenPacket("udp4", "0.0.0.0")
		if err != nil {
			return result, fmt.Errorf("open ICMP socket: %w", err)
		}
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	id := os.Getpid() & 0xffff
	result.Sent = count
	total := time.Duration(0)
	for seq := 1; seq <= count; seq++ {
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		msg := &icmp.Message{
			Type: ipv4.ICMPTypeEcho,
			Code: 0,
			Body: &icmp.Echo{ID: id, Seq: seq, Data: []byte("vantage-probe")},
		}
		var destination net.Addr
		if rawSocket {
			destination = &net.IPAddr{IP: ip4}
		} else {
			destination = &net.UDPAddr{IP: ip4}
		}
		deadline := time.Now().Add(timeout)
		_ = conn.SetDeadline(deadline)
		started := time.Now()
		wire, marshalErr := msg.Marshal(nil)
		if marshalErr != nil {
			result.LostCount++
			continue
		}
		if _, err := conn.WriteTo(wire, destination); err != nil {
			if ctx.Err() != nil {
				return result, ctx.Err()
			}
			result.LostCount++
			continue
		}
		buf := make([]byte, 1500)
		for {
			n, peer, readErr := conn.ReadFrom(buf)
			if readErr != nil {
				if ctx.Err() != nil {
					return result, ctx.Err()
				}
				var netErr net.Error
				if errors.As(readErr, &netErr) && netErr.Timeout() {
					break
				}
				if errors.Is(readErr, net.ErrClosed) {
					break
				}
				break
			}
			parsed, parseErr := icmp.ParseMessage(1, buf[:n])
			if parseErr != nil || parsed.Type != ipv4.ICMPTypeEchoReply {
				continue
			}
			echo, ok := parsed.Body.(*icmp.Echo)
			if !ok || echo.Seq != seq {
				continue
			}
			if rawSocket && echo.ID != id {
				continue
			}
			if peer != nil {
				if addr, ok := peer.(*net.IPAddr); ok && addr.IP != nil && !addr.IP.Equal(ip4) {
					continue
				}
				if addr, ok := peer.(*net.UDPAddr); ok && addr.IP != nil && !addr.IP.Equal(ip4) {
					continue
				}
			}
			if time.Now().After(deadline) {
				break
			}
			rtt := time.Since(started)
			result.RTTs = append(result.RTTs, rtt)
			result.Received++
			total += rtt
			if result.Min == 0 || rtt < result.Min {
				result.Min = rtt
			}
			if rtt > result.Max {
				result.Max = rtt
			}
			break
		}
		if seq < count {
			select {
			case <-ctx.Done():
				return result, ctx.Err()
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	result.LostCount = result.Sent - result.Received
	if result.Received > 0 {
		result.Avg = total / time.Duration(result.Received)
	}
	return result, nil
}
