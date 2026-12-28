package rescue

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"

	"vantage/internal/guard"
	"vantage/internal/ipc"
)

type Client struct {
	Socket  string
	Timeout time.Duration
}

// Call sends one newline-framed JSON request over the admin Unix socket and
// closes the connection after reading one response line.
func (c *Client) Call(ctx context.Context, request ipc.Request, timeout time.Duration) (ipc.Response, error) {
	if c.Socket == "" {
		return ipc.Response{}, errors.New("admin socket path is empty")
	}
	if timeout <= 0 {
		timeout = c.Timeout
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialer := net.Dialer{Timeout: time.Second}
	conn, err := dialer.DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return ipc.Response{}, fmt.Errorf("connect %s: %w", c.Socket, err)
	}
	defer conn.Close()
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)
	raw, err := json.Marshal(request)
	if err != nil {
		return ipc.Response{}, err
	}
	raw = append(raw, '\n')
	if _, err := conn.Write(raw); err != nil {
		return ipc.Response{}, fmt.Errorf("send request: %w", err)
	}
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 4096), ipc.MaxLineBytes)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return ipc.Response{}, fmt.Errorf("read response: %w", err)
		}
		return ipc.Response{}, errors.New("guardd closed the connection without a response")
	}
	var response ipc.Response
	if err := json.Unmarshal(scanner.Bytes(), &response); err != nil {
		return ipc.Response{}, fmt.Errorf("decode response: %w", err)
	}
	return response, nil
}

// OfflineStatus synthesizes the same status view from the durable WAL when
// guardd is unreachable.
func OfflineStatus(store *guard.Store, now time.Time) (*guard.Status, error) {
	journal, exists, err := store.LoadJournal()
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, errors.New("journal.json not found in state directory")
	}
	status := &guard.Status{
		State: journal.State, Active: journal.IsActive(), TxID: journal.TxID,
		OperationSummary: journal.OperationSummary, PreFingerprint: journal.PreFingerprint,
		PostFingerprint: journal.PostFingerprint, CreatedAt: journal.CreatedAt,
		AppliedAt: journal.AppliedAt, Deadline: journal.Deadline, Retries: journal.Retries,
		Error: journal.Error, Reason: journal.Reason, ConfirmMinutes: journal.ConfirmMinutes,
		ConsecutiveFailures: journal.ConsecutiveFailures, LastProbeAt: journal.LastProbeAt,
		LastProbeError: journal.LastProbeError, HealthBaseline: journal.Baseline,
		BootID: journal.BootID, RescueRuleID: journal.RescueRuleID, Now: now.UTC(),
	}
	if journal.IsActive() && !journal.Deadline.IsZero() {
		remaining := journal.Deadline.Sub(now)
		if remaining > 0 {
			status.RemainingSeconds = int64((remaining + time.Second - 1) / time.Second)
		}
	}
	if info, ok := store.CurrentInfo(); ok {
		copyInfo := info
		status.Baseline = &copyInfo
	}
	return status, nil
}
