package guard

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"
)

// Notifier is a small pure-Go sd_notify client. It supports pathname and
// abstract (@...) systemd notify sockets without any cgo or external binary.
type Notifier struct {
	Address string
}

func NewNotifierFromEnv() *Notifier {
	return &Notifier{Address: os.Getenv("NOTIFY_SOCKET")}
}

func (n *Notifier) Enabled() bool { return n != nil && n.Address != "" }

func (n *Notifier) Send(state string) error {
	if !n.Enabled() {
		return nil
	}
	addr := &net.UnixAddr{Name: n.Address, Net: "unixgram"}
	conn, err := net.DialUnix("unixgram", nil, addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := conn.Write([]byte(state)); err != nil {
		return err
	}
	return nil
}

func (n *Notifier) WatchdogInterval() time.Duration {
	raw := os.Getenv("WATCHDOG_USEC")
	if raw == "" {
		return 5 * time.Second
	}
	micros, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || micros <= 0 {
		return 5 * time.Second
	}
	interval := time.Duration(micros) * time.Microsecond / 4
	if interval > 5*time.Second {
		interval = 5 * time.Second
	}
	if interval < 250*time.Millisecond {
		interval = 250 * time.Millisecond
	}
	return interval
}

// RunWatchdog sends WATCHDOG=1 only while the main loop heartbeat is fresh.
// A stale heartbeat intentionally stops feeding systemd's watchdog.
func (n *Notifier) RunWatchdog(ctx context.Context, lastHeartbeat func() time.Time, freshness time.Duration, logf func(string, ...any)) {
	if !n.Enabled() {
		return
	}
	ticker := time.NewTicker(n.WatchdogInterval())
	defer ticker.Stop()
	warned := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			last := lastHeartbeat()
			if last.IsZero() || time.Since(last) > freshness {
				if !warned && logf != nil {
					logf("event=watchdog_suppressed reason=stale_main_loop_heartbeat")
					warned = true
				}
				continue
			}
			warned = false
			if err := n.Send("WATCHDOG=1"); err != nil && logf != nil {
				logf("event=watchdog_notify_error error=%q", err.Error())
			}
		}
	}
}

func (n *Notifier) Ready(status string) error {
	if status == "" {
		status = "Vantage guardd ready"
	}
	return n.Send(fmt.Sprintf("READY=1\nSTATUS=%s", oneLineStatus(status)))
}

func (n *Notifier) Status(status string) error {
	return n.Send("STATUS=" + oneLineStatus(status))
}

func (n *Notifier) Stopping() error { return n.Send("STOPPING=1\nSTATUS=Stopping") }

func oneLineStatus(raw string) string {
	out := make([]byte, 0, len(raw))
	for i := 0; i < len(raw) && len(out) < 200; i++ {
		if raw[i] >= 0x20 && raw[i] <= 0x7e {
			out = append(out, raw[i])
		}
	}
	if len(out) == 0 {
		return "Vantage guardd"
	}
	return string(out)
}
