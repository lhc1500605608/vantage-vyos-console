//go:build !windows

package backup

import (
	"errors"
	"syscall"
)

// processAlive reports whether pid exists. It is used only to recognize a
// stale backup lock left behind by a process that no longer exists.
func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	if err == nil {
		return true
	}
	return !errors.Is(err, syscall.ESRCH)
}
