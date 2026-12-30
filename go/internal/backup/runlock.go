package backup

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const maxLockFileBytes = 128

// ErrRunLocked reports that another process holds the managed-directory lock.
var ErrRunLocked = errors.New("another backup operation is already running in this directory")

// dirLock is an exclusive advisory lock held through an O_EXCL lock file in
// the managed output directory. It serializes `backup run` and `backup prune`
// across processes; release removes the file.
type dirLock struct {
	path string
}

// acquireRunLock creates <dir>/.vantage-backup.lock with O_CREATE|O_EXCL and
// mode 0600. If the lock exists and was left by a process that is no longer
// alive (Unix only), it is treated as stale and replaced once. A lock file
// that is a symlink or non-regular file is never removed or followed.
func acquireRunLock(dir string) (*dirLock, error) {
	path := filepath.Join(dir, runLockFileName)
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			_, writeErr := fmt.Fprintf(f, "pid=%d\n", os.Getpid())
			syncErr := f.Sync()
			closeErr := f.Close()
			if writeErr != nil || syncErr != nil || closeErr != nil {
				_ = os.Remove(path)
				return nil, fmt.Errorf("initialize backup directory lock: %v", errors.Join(writeErr, syncErr, closeErr))
			}
			return &dirLock{path: path}, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("acquire backup directory lock: %w", err)
		}
		info, statErr := os.Lstat(path)
		if errors.Is(statErr, os.ErrNotExist) {
			continue
		}
		if statErr != nil {
			return nil, fmt.Errorf("inspect backup directory lock: %w", statErr)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, errors.New("backup lock path exists but is not a regular file; refusing to proceed")
		}
		if pid, ok := readLockPID(path); ok && !processAlive(pid) && attempt == 0 {
			if rmErr := os.Remove(path); rmErr == nil {
				continue
			}
		}
		return nil, fmt.Errorf("%w (lock: %s)", ErrRunLocked, path)
	}
	return nil, errors.New("could not acquire the backup directory lock")
}

func (l *dirLock) release() error {
	if l == nil || l.path == "" {
		return nil
	}
	err := os.Remove(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// readLockPID parses the pid=<n> line written by acquireRunLock.
func readLockPID(path string) (int, bool) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer f.Close()
	buf := make([]byte, maxLockFileBytes+1)
	n, _ := f.Read(buf)
	if n <= 0 || n > maxLockFileBytes {
		return 0, false
	}
	for _, line := range strings.Split(string(buf[:n]), "\n") {
		if strings.HasPrefix(line, "pid=") {
			pid, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "pid=")))
			if err != nil || pid <= 0 {
				return 0, false
			}
			return pid, true
		}
	}
	return 0, false
}
