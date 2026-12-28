//go:build windows

package containers

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"time"
)

const errorPipeBusy syscall.Errno = 231 // ERROR_PIPE_BUSY

// pipeConn adapts a synchronous Windows named-pipe handle to net.Conn. Deadlines
// are accepted but not enforced (the HTTP transport only needs them to be set).
type pipeConn struct {
	file *os.File
}

func (c *pipeConn) Read(p []byte) (int, error)  { return c.file.Read(p) }
func (c *pipeConn) Write(p []byte) (int, error) { return c.file.Write(p) }
func (c *pipeConn) Close() error                { return c.file.Close() }

type pipeAddr string

func (a pipeAddr) Network() string { return "npipe" }
func (a pipeAddr) String() string  { return string(a) }

func (c *pipeConn) LocalAddr() net.Addr              { return pipeAddr(c.file.Name()) }
func (c *pipeConn) RemoteAddr() net.Addr             { return pipeAddr(c.file.Name()) }
func (c *pipeConn) SetDeadline(time.Time) error      { return nil }
func (c *pipeConn) SetReadDeadline(time.Time) error  { return nil }
func (c *pipeConn) SetWriteDeadline(time.Time) error { return nil }

var _ io.ReadWriteCloser = (*pipeConn)(nil)

// dialNamedPipe opens a Windows named pipe exposed by Docker Desktop or Podman.
func dialNamedPipe(ctx context.Context, pipePath string) (net.Conn, error) {
	pathPtr, err := syscall.UTF16PtrFromString(pipePath)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		handle, openErr := syscall.CreateFile(pathPtr, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_EXISTING, 0, 0)
		if openErr == nil {
			return &pipeConn{file: os.NewFile(uintptr(handle), pipePath)}, nil
		}
		busy := errors.Is(openErr, errorPipeBusy) || errors.Is(openErr, syscall.ERROR_FILE_NOT_FOUND)
		if !busy || time.Now().After(deadline) {
			return nil, openErr
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}
