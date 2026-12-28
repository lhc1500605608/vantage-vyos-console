//go:build !linux

package vyos

import (
	"context"
	"time"
)

// LinuxBackend exists on every platform so callers can configure timeouts
// before cross-compiling; its methods are unsupported outside Linux.
type LinuxBackend struct {
	VbashPath string
	Timeout   time.Duration
}

func NewLinuxBackend(vbashPath string) Backend {
	if vbashPath == "" {
		vbashPath = "/usr/bin/vbash"
	}
	return &LinuxBackend{VbashPath: vbashPath, Timeout: 30 * time.Second}
}

func (*LinuxBackend) Capture(context.Context) (Snapshot, error)  { return Snapshot{}, ErrUnsupported }
func (*LinuxBackend) Apply(context.Context, []Change, int) error { return ErrUnsupported }
func (*LinuxBackend) Confirm(context.Context) error              { return ErrUnsupported }
func (*LinuxBackend) Save(context.Context) error                 { return ErrUnsupported }
func (*LinuxBackend) LoadCommit(context.Context, string) error   { return ErrUnsupported }
