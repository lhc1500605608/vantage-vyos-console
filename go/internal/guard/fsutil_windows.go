//go:build windows

package guard

import (
	"os"
	"path/filepath"
)

// Windows cannot fsync a directory through os.File; the rename itself is the
// durability boundary for unit tests on the development host.
func syncDirectory(string) error { return nil }

// Production guardd is Linux-only. On Windows tests lkg.boot is a regular copy
// so the snapshot store remains exercisable without symlink privileges.
func updateLatestLink(snapshotsDir, targetName string) error {
	data, err := os.ReadFile(filepath.Join(snapshotsDir, targetName))
	if err != nil {
		return err
	}
	return atomicWriteFile(filepath.Join(snapshotsDir, "lkg.boot"), data, 0o600)
}
