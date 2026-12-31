package router

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"vantage/internal/changes"
	"vantage/internal/hostfacts"
	"vantage/internal/ipc"
	"vantage/internal/vyos"
)

// GuardTx is the transaction view guardd returns for apply/confirm/rollback.
type GuardTx struct {
	TxID     string
	State    string
	Deadline *time.Time
	Message  string
}

// GuardClient is the narrow seam between the live change backend and guardd's
// API socket. guardd owns commit-confirm, verification and rollback; the API
// only submits structured changes and confirms/rolls back its own transactions.
type GuardClient interface {
	Apply(ctx context.Context, summary string, ops []vyos.Change) (*GuardTx, error)
	Confirm(ctx context.Context, txID string) (*GuardTx, error)
	Rollback(ctx context.Context, txID string) (*GuardTx, error)
}

// GuardCallError is a logical failure reported by guardd (OK=false) or a
// transport failure talking to its socket.
type GuardCallError struct {
	Code      string
	Message   string
	State     string
	TxID      string
	Transport bool
}

func (e *GuardCallError) Error() string { return e.Message }

// SocketGuardClient speaks guardd's newline-delimited JSON protocol over the
// API Unix socket (VANTAGE_GUARD_SOCKET, default /run/vantage/guardd-api.sock).
type SocketGuardClient struct {
	Socket      string
	CallTimeout time.Duration
}

func (c *SocketGuardClient) call(ctx context.Context, request ipc.Request, timeout time.Duration) (*GuardTx, error) {
	if c.Socket == "" {
		return nil, &GuardCallError{Code: "NO_SOCKET", Message: "未配置 guardd API socket 路径。", Transport: true}
	}
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	if c.CallTimeout > 0 && c.CallTimeout < timeout {
		timeout = c.CallTimeout
	}
	dialer := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return nil, &GuardCallError{Code: "GUARD_UNREACHABLE", Message: "无法连接 guardd：" + err.Error(), Transport: true}
	}
	defer conn.Close()
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)
	raw, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	if _, err := conn.Write(raw); err != nil {
		return nil, &GuardCallError{Code: "GUARD_IO", Message: "向 guardd 发送请求失败：" + err.Error(), Transport: true}
	}
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 4096), ipc.MaxLineBytes)
	if !scanner.Scan() {
		msg := "guardd 未返回响应即关闭了连接。"
		if err := scanner.Err(); err != nil {
			msg = "读取 guardd 响应失败：" + err.Error()
		}
		return nil, &GuardCallError{Code: "GUARD_IO", Message: msg, Transport: true}
	}
	var response ipc.Response
	if err := json.Unmarshal(scanner.Bytes(), &response); err != nil {
		return nil, &GuardCallError{Code: "GUARD_PROTOCOL", Message: "无法解析 guardd 响应：" + err.Error(), Transport: true}
	}
	if !response.OK {
		message := strings.TrimSpace(response.Error)
		if message == "" {
			message = strings.TrimSpace(response.Message)
		}
		if message == "" {
			message = "guardd 拒绝了请求。"
		}
		return nil, &GuardCallError{Code: response.Code, Message: message, State: string(response.State), TxID: response.TxID}
	}
	return &GuardTx{TxID: response.TxID, State: string(response.State), Deadline: response.Deadline, Message: response.Message}, nil
}

// Apply submits structured changes to guardd for commit-confirm.
func (c *SocketGuardClient) Apply(ctx context.Context, summary string, ops []vyos.Change) (*GuardTx, error) {
	return c.call(ctx, ipc.Request{Op: "apply", Summary: summary, Changes: ops}, 90*time.Second)
}

// Confirm confirms a transaction previously submitted through the API socket.
func (c *SocketGuardClient) Confirm(ctx context.Context, txID string) (*GuardTx, error) {
	return c.call(ctx, ipc.Request{Op: "confirm", TxID: txID}, 90*time.Second)
}

// Rollback rolls back a transaction previously submitted through the API socket.
func (c *SocketGuardClient) Rollback(ctx context.Context, txID string) (*GuardTx, error) {
	return c.call(ctx, ipc.Request{Op: "rollback", TxID: txID}, 180*time.Second)
}

// HostObs fetches the read-only privileged host observation snapshot
// (conntrack, kernel firewall logs, multi-source DHCP leases) from guardd.
func (c *SocketGuardClient) HostObs(ctx context.Context) (*hostfacts.PrivilegedSnapshot, error) {
	if c == nil || c.Socket == "" {
		return nil, &GuardCallError{Code: "NO_SOCKET", Message: "未配置 guardd API socket 路径。", Transport: true}
	}
	dialer := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return nil, &GuardCallError{Code: "GUARD_UNREACHABLE", Message: "无法连接 guardd：" + err.Error(), Transport: true}
	}
	defer conn.Close()
	deadline := time.Now().Add(6 * time.Second)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)
	raw, err := json.Marshal(ipc.Request{Op: "host-obs"})
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	if _, err := conn.Write(raw); err != nil {
		return nil, &GuardCallError{Code: "GUARD_IO", Message: "向 guardd 发送请求失败：" + err.Error(), Transport: true}
	}
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 4096), ipc.MaxLineBytes)
	if !scanner.Scan() {
		return nil, &GuardCallError{Code: "GUARD_IO", Message: "guardd 未返回 host-obs 响应。", Transport: true}
	}
	var response ipc.Response
	if err := json.Unmarshal(scanner.Bytes(), &response); err != nil {
		return nil, &GuardCallError{Code: "GUARD_PROTOCOL", Message: "无法解析 guardd 响应：" + err.Error(), Transport: true}
	}
	if !response.OK || response.HostObs == nil {
		return nil, &GuardCallError{Code: response.Code, Message: response.Error}
	}
	return response.HostObs, nil
}

func asGuardCallError(err error) (*GuardCallError, bool) {
	var callErr *GuardCallError
	if errors.As(err, &callErr) {
		return callErr, true
	}
	return nil, false
}

func opsToVyosChanges(ops []changes.VyosOp) []vyos.Change {
	out := make([]vyos.Change, 0, len(ops))
	for _, op := range ops {
		change := vyos.Change{Action: op.Op, Path: op.Path}
		if op.Value != nil {
			change.Value = *op.Value
		}
		out = append(out, change)
	}
	return out
}

// LiveChangeBackend performs the router-side effects of applying, confirming
// and reverting a live change. GuardBackend routes everything through guardd;
// DirectBackend talks to the VyOS HTTP API directly (no watchdog).
type LiveChangeBackend interface {
	Apply(ctx context.Context, change *changes.StoredChange) (snapshot *string, err error)
	Confirm(ctx context.Context, change *changes.StoredChange, snapshot *string) (warnings []string, err error)
	Revert(ctx context.Context, change *changes.StoredChange, snapshot *string) error
}

// GuardBackend submits live changes to guardd through its API socket.
// SecretStore is the read-only Vault surface needed by guarded changes.
// Values are resolved only in memory immediately before guardd submission.
type SecretStore interface {
	Has(name string) (bool, error)
	ResolveReferences(template string) (string, error)
}

func secretResolver(store SecretStore) func(name string) (string, error) {
	if store == nil {
		return nil
	}
	return func(name string) (string, error) {
		return store.ResolveReferences("${SECRET:" + name + "}")
	}
}

type GuardBackend struct {
	Guard         GuardClient
	ResolveSecret func(name string) (string, error)
}

// Apply implements LiveChangeBackend.
func (b *GuardBackend) Apply(ctx context.Context, change *changes.StoredChange) (*string, error) {
	if b.Guard == nil {
		return nil, changes.NewAppError(502, "ROUTER_APPLY_FAILED", "未配置 guardd 客户端，无法应用变更。")
	}
	ops, err := changes.OperationsForActionWithSecrets(change.Action, changes.OperationDialect{}, b.ResolveSecret)
	if err != nil {
		return nil, err
	}
	// Guard's journal and serial TUI are ASCII-only; keep the durable summary technical rather than localized UI text.
	summary := fmt.Sprintf("Vantage API change %s (%d operations)", change.Kind, len(ops))
	tx, err := b.Guard.Apply(ctx, summary, opsToVyosChanges(ops))
	if err != nil {
		if callErr, ok := asGuardCallError(err); ok {
			switch callErr.Code {
			case "ACTIVE_TRANSACTION":
				return nil, changes.NewAppError(409, "CONFIRM_IN_PROGRESS", "guardd 当前有正在生效的变更，请先确认或等待其结束。")
			case "INVALID_CHANGE":
				return nil, changes.Errorf(400, "VALIDATION_ERROR", "guardd 拒绝了该配置操作：%s", callErr.Message)
			case "GUARD_UNREACHABLE":
				return nil, changes.Errorf(502, "ROUTER_APPLY_FAILED", "无法连接 guardd，变更未提交：%s", callErr.Message)
			}
			return nil, changes.Errorf(502, "ROUTER_APPLY_FAILED", "guardd 未能应用该变更：%s（%s）", callErr.Message, callErr.Code)
		}
		return nil, changes.Errorf(502, "ROUTER_APPLY_FAILED", "guardd 未能应用该变更：%s", err.Error())
	}
	if tx == nil || tx.TxID == "" {
		return nil, changes.NewAppError(502, "ROUTER_APPLY_FAILED", "guardd 未返回事务编号，无法确认变更是否已生效，请立即核对路由器状态。")
	}
	txID := tx.TxID
	return &txID, nil
}

// Confirm implements LiveChangeBackend.
func (b *GuardBackend) Confirm(ctx context.Context, change *changes.StoredChange, snapshot *string) ([]string, error) {
	if b.Guard == nil {
		return nil, changes.NewAppError(502, "ROUTER_CONFIRM_FAILED", "未配置 guardd 客户端，无法确认变更。")
	}
	if snapshot == nil || *snapshot == "" {
		return nil, changes.NewAppError(502, "ROUTER_CONFIRM_FAILED", "缺少 guardd 事务编号，无法确认变更，请核对路由器状态。")
	}
	_, err := b.Guard.Confirm(ctx, *snapshot)
	if err != nil {
		if callErr, ok := asGuardCallError(err); ok {
			switch callErr.Code {
			case "CONFIRM_EXPIRED", "CONFIG_ALREADY_REVERTED", "NO_ACTIVE_TRANSACTION":
				return nil, changes.NewAppError(409, "CONFIRM_EXPIRED", "确认已超时，路由器已回滚到应用前配置。")
			case "TX_MISMATCH":
				return nil, changes.NewAppError(409, "INVALID_STATE", "当前生效的事务与待确认的变更不一致，请核对路由器状态。")
			}
			return nil, changes.Errorf(502, "ROUTER_CONFIRM_FAILED", "无法确认或保存配置：%s（%s）", callErr.Message, callErr.Code)
		}
		return nil, changes.Errorf(502, "ROUTER_CONFIRM_FAILED", "无法确认或保存配置：%s", err.Error())
	}
	return []string{}, nil
}

// Revert implements LiveChangeBackend. guardd owns the rollback timer; this
// asks it to roll back immediately and treats an already-resolved transaction
// as successfully reverted.
func (b *GuardBackend) Revert(ctx context.Context, change *changes.StoredChange, snapshot *string) error {
	if b.Guard == nil {
		return changes.NewAppError(502, "ROLLBACK_FAILED", "未配置 guardd 客户端，无法回滚变更。")
	}
	if snapshot == nil || *snapshot == "" {
		return changes.NewAppError(502, "ROLLBACK_UNVERIFIED", "缺少事务编号，无法确认回滚结果，请立即检查路由器。")
	}
	if _, err := b.Guard.Rollback(ctx, *snapshot); err != nil {
		if callErr, ok := asGuardCallError(err); ok {
			if callErr.Code == "NO_ACTIVE_TRANSACTION" {
				// guardd already rolled back (its own timer or a previous attempt).
				return nil
			}
			return changes.Errorf(502, "ROLLBACK_FAILED", "guardd 未能回滚变更：%s（%s）", callErr.Message, callErr.Code)
		}
		return changes.Errorf(502, "ROLLBACK_FAILED", "guardd 回滚失败：%s", err.Error())
	}
	return nil
}

// DirectBackend talks to the VyOS HTTP API directly, mirroring Node's live
// router: configure with confirm_time, confirm + save, and fingerprint polling
// for rollback verification. It provides no independent watchdog.
type DirectBackend struct {
	Client         *VyosClient
	ResolveSecret  func(name string) (string, error)
	ConfirmSeconds int
	Version        func(ctx context.Context) string
	PollInterval   time.Duration
	PollTimeout    time.Duration
}

// Apply implements LiveChangeBackend.
func (b *DirectBackend) Apply(ctx context.Context, change *changes.StoredChange) (*string, error) {
	baselineConfig, err := b.Client.ShowConfig(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("读取应用前配置失败：%w", err)
	}
	// Store only a one-way fingerprint of the pre-change config, never the
	// config itself: it contains secrets.
	baseline, err := ConfigFingerprint(baselineConfig)
	if err != nil {
		return nil, fmt.Errorf("计算应用前配置指纹失败：%w", err)
	}
	version := b.Client.Info(ctx).Version
	if version == "" && b.Version != nil {
		version = b.Version(ctx)
	}
	_, minutes := changes.ConfirmWindow(changes.ModeLive, b.ConfirmSeconds)
	ops, err := changes.OperationsForActionWithSecrets(change.Action, changes.OperationDialect{DHCPMacLeaf: DHCPMacLeafFor(version)}, b.ResolveSecret)
	if err != nil {
		return nil, changes.Errorf(502, "ROUTER_APPLY_FAILED", "无法生成 VyOS 配置操作：%s", err.Error())
	}
	if _, err := b.Client.Configure(ctx, ops, minutes); err != nil {
		return nil, err
	}
	return &baseline, nil
}

// Confirm implements LiveChangeBackend.
func (b *DirectBackend) Confirm(ctx context.Context, change *changes.StoredChange, snapshot *string) ([]string, error) {
	if _, err := b.Client.ConfirmConfigure(ctx); err != nil {
		return nil, err
	}
	warnings := []string{}
	if _, err := b.Client.SaveConfig(ctx); err != nil {
		warnings = append(warnings, "运行配置已确认，但写入启动配置失败："+err.Error())
	}
	return warnings, nil
}

// Revert implements LiveChangeBackend. It polls the running config until its
// fingerprint matches the pre-change baseline, because VyOS owns the timer and
// may be unavailable briefly while reloading.
func (b *DirectBackend) Revert(ctx context.Context, change *changes.StoredChange, snapshot *string) error {
	if snapshot == nil || *snapshot == "" {
		return changes.NewAppError(502, "ROLLBACK_UNVERIFIED", "缺少应用前配置指纹，无法核对回滚结果，请立即检查路由器。")
	}
	timeout := b.PollTimeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	interval := b.PollInterval
	if interval <= 0 {
		interval = time.Second
	}
	deadline := time.Now().Add(timeout)
	lastProblem := ""
	for time.Now().Before(deadline) {
		current, err := b.Client.ShowConfig(ctx, nil)
		if err == nil {
			if fingerprint, ferr := ConfigFingerprint(current); ferr == nil {
				if fingerprint == *snapshot {
					return nil
				}
				lastProblem = ""
			} else {
				lastProblem = ferr.Error()
			}
		} else {
			lastProblem = err.Error()
		}
		select {
		case <-ctx.Done():
			return changes.NewAppError(504, "ROLLBACK_UNCONFIRMED", "等待期间无法确认路由器恢复："+ctx.Err().Error())
		case <-time.After(interval):
		}
	}
	if lastProblem != "" {
		return changes.NewAppError(504, "ROLLBACK_UNCONFIRMED", "等待期间无法确认路由器恢复："+lastProblem)
	}
	return changes.NewAppError(504, "ROLLBACK_UNCONFIRMED", "等待期间运行配置仍未恢复到应用前状态")
}
