package backupweb

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"time"

	"vantage/internal/backup"
	"vantage/internal/ipc"
)

// CallError is a backup IPC failure classified for HTTP mapping. It never
// carries raw server error text so untrusted detail cannot reach clients.
type CallError struct {
	Code      string
	Transport bool
}

func (e *CallError) Error() string { return e.Code }

// Client is the short-timeout guardd backup IPC client. Every call uses a
// fresh connection and its own deadline.
type Client struct {
	Socket string

	StatusTimeout time.Duration
	RunTimeout    time.Duration
	VerifyTimeout time.Duration
	ChunkTimeout  time.Duration
	DialTimeout   time.Duration
	// ChunkBytes is clamped to 1..backup.MaxDownloadChunkBytes.
	ChunkBytes int
}

// NewClient returns a client with conservative per-operation timeouts.
func NewClient(socket string) *Client {
	return &Client{
		Socket:        socket,
		StatusTimeout: 3 * time.Second,
		RunTimeout:    100 * time.Second,
		VerifyTimeout: 100 * time.Second,
		ChunkTimeout:  10 * time.Second,
		DialTimeout:   2 * time.Second,
		ChunkBytes:    backup.MaxDownloadChunkBytes,
	}
}

func (c *Client) statusTimeout() time.Duration {
	if c.StatusTimeout > 0 {
		return c.StatusTimeout
	}
	return 3 * time.Second
}

func (c *Client) runTimeout() time.Duration {
	if c.RunTimeout > 0 {
		return c.RunTimeout
	}
	return 100 * time.Second
}

func (c *Client) verifyTimeout() time.Duration {
	if c.VerifyTimeout > 0 {
		return c.VerifyTimeout
	}
	return 100 * time.Second
}

func (c *Client) chunkTimeout() time.Duration {
	if c.ChunkTimeout > 0 {
		return c.ChunkTimeout
	}
	return 10 * time.Second
}

func (c *Client) dialTimeout() time.Duration {
	if c.DialTimeout > 0 {
		return c.DialTimeout
	}
	return 2 * time.Second
}

func (c *Client) chunkBytes() int {
	n := c.ChunkBytes
	if n <= 0 || n > backup.MaxDownloadChunkBytes {
		n = backup.MaxDownloadChunkBytes
	}
	return n
}

// call sends one request within timeout and decodes the single-line response.
func (c *Client) call(ctx context.Context, req ipc.Request, timeout time.Duration) (ipc.Response, *CallError) {
	if c.Socket == "" {
		return ipc.Response{}, &CallError{Code: "BACKUP_UNAVAILABLE", Transport: true}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dialer := net.Dialer{Timeout: c.dialTimeout()}
	conn, err := dialer.DialContext(callCtx, "unix", c.Socket)
	if err != nil {
		if errors.Is(callCtx.Err(), context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return ipc.Response{}, &CallError{Code: "BACKUP_TIMEOUT", Transport: true}
		}
		return ipc.Response{}, &CallError{Code: "GUARD_UNREACHABLE", Transport: true}
	}
	defer conn.Close()
	stop := context.AfterFunc(callCtx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := callCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return ipc.Response{}, &CallError{Code: "BACKUP_FAILED"}
	}
	raw = append(raw, '\n')
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 4096), ipc.MaxLineBytes)
	if _, err := conn.Write(raw); err != nil {
		// guardd rejects an unauthorized or unwanted peer immediately after
		// accept, sometimes before reading the request. Give an already-sent
		// rejection line a brief chance to arrive before reporting transport
		// failure.
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	}
	if !scanner.Scan() {
		switch {
		case errors.Is(callCtx.Err(), context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded):
			return ipc.Response{}, &CallError{Code: "BACKUP_TIMEOUT", Transport: true}
		case errors.Is(ctx.Err(), context.Canceled):
			return ipc.Response{}, &CallError{Code: "BACKUP_CANCELED", Transport: true}
		default:
			return ipc.Response{}, &CallError{Code: "GUARD_IO", Transport: true}
		}
	}
	var resp ipc.Response
	if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
		return ipc.Response{}, &CallError{Code: "GUARD_PROTOCOL", Transport: true}
	}
	if !resp.OK {
		code := strings.TrimSpace(resp.Code)
		if code == "" {
			code = "BACKUP_FAILED"
		}
		return ipc.Response{}, &CallError{Code: code}
	}
	return resp, nil
}

// Status fetches the safe backup status from guardd.
func (c *Client) Status(ctx context.Context) (*backup.Status, *CallError) {
	resp, cerr := c.call(ctx, ipc.Request{Op: OpStatus}, c.statusTimeout())
	if cerr != nil {
		return nil, cerr
	}
	if resp.BackupStatus == nil {
		return nil, &CallError{Code: "UNSUPPORTED"}
	}
	return resp.BackupStatus, nil
}

// Run asks guardd to create one encrypted backup and apply retention. An
// optional validated target is sent as an ephemeral per-run WebDAV override;
// without one guardd keeps its own environment-configured destination.
func (c *Client) Run(ctx context.Context, target ...*backup.WebDAVConfig) (*backup.RunSummary, *CallError) {
	var ephemeral *backup.WebDAVConfig
	if len(target) > 0 {
		ephemeral = target[0]
	}
	resp, cerr := c.call(ctx, ipc.Request{Op: OpRun, BackupWebDAV: ephemeral}, c.runTimeout())
	if cerr != nil {
		return nil, cerr
	}
	if resp.BackupRun == nil {
		return nil, &CallError{Code: "GUARD_PROTOCOL"}
	}
	return resp.BackupRun, nil
}

// Verify asks guardd to decrypt and authenticate every tracked backup.
func (c *Client) Verify(ctx context.Context) (*backup.VerifySummary, *CallError) {
	resp, cerr := c.call(ctx, ipc.Request{Op: OpVerify}, c.verifyTimeout())
	if cerr != nil {
		return nil, cerr
	}
	if resp.BackupVerify == nil {
		return nil, &CallError{Code: "GUARD_PROTOCOL"}
	}
	return resp.BackupVerify, nil
}

// Download streams one manifest-tracked ciphertext in bounded chunks and
// returns the assembled bytes only after the size and SHA-256 reported by
// guardd match. Any discrepancy is reported as INTEGRITY; no partial data is
// returned to the caller.
func (c *Client) Download(ctx context.Context, name string) ([]byte, *CallError) {
	if !backup.IsManagedBackupName(name) || filepath.Base(name) != name || strings.ContainsAny(name, `/\`) {
		return nil, &CallError{Code: "INVALID_NAME"}
	}
	chunkBytes := c.chunkBytes()
	var out bytes.Buffer
	digest := sha256.New()
	offset := int64(0)
	total := int64(-1)
	wantSHA := ""
	for {
		resp, cerr := c.call(ctx, ipc.Request{Op: OpDownload, Name: name, Offset: offset, Length: chunkBytes}, c.chunkTimeout())
		if cerr != nil {
			return nil, cerr
		}
		chunk := resp.BackupChunk
		if chunk == nil || chunk.Name != name || chunk.Offset != offset || chunk.TotalSize <= 0 || chunk.TotalSize > int64(backup.MaxManagedBackupBytes) {
			return nil, &CallError{Code: "GUARD_PROTOCOL"}
		}
		if len(chunk.Data) == 0 || len(chunk.Data) > chunkBytes {
			return nil, &CallError{Code: "GUARD_PROTOCOL"}
		}
		if total < 0 {
			if chunk.SHA256 == "" {
				return nil, &CallError{Code: "GUARD_PROTOCOL"}
			}
			total = chunk.TotalSize
			wantSHA = chunk.SHA256
			out.Grow(int(total))
		} else if chunk.TotalSize != total {
			return nil, &CallError{Code: "GUARD_PROTOCOL"}
		}
		remaining := total - offset
		if int64(len(chunk.Data)) > remaining {
			return nil, &CallError{Code: "GUARD_PROTOCOL"}
		}
		if int64(len(chunk.Data)) < remaining && len(chunk.Data) != chunkBytes {
			return nil, &CallError{Code: "GUARD_PROTOCOL"}
		}
		out.Write(chunk.Data)
		digest.Write(chunk.Data)
		offset += int64(len(chunk.Data))
		if offset == total {
			break
		}
		if out.Len() > backup.MaxManagedBackupBytes {
			return nil, &CallError{Code: "GUARD_PROTOCOL"}
		}
	}
	data := out.Bytes()
	container, known := backup.ContainerOfManagedName(name)
	if !known {
		return nil, &CallError{Code: "INVALID_NAME"}
	}
	if container == backup.ContainerArchive {
		if len(data) < 2 || data[0] != 0x1f || data[1] != 0x8b {
			return nil, &CallError{Code: "INTEGRITY"}
		}
	} else if len(data) < len(backup.FileMagic) || string(data[:len(backup.FileMagic)]) != backup.FileMagic {
		return nil, &CallError{Code: "INTEGRITY"}
	}
	if hex.EncodeToString(digest.Sum(nil)) != wantSHA {
		return nil, &CallError{Code: "INTEGRITY"}
	}
	return data, nil
}
