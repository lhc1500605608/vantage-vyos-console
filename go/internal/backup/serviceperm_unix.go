//go:build !windows

package backup

import (
	"errors"
	"os"
)

// checkOwnerOnlyDir requires the managed backup directory to be inaccessible
// to group and others; ciphertext and manifest files are owner-only as well.
func checkOwnerOnlyDir(info os.FileInfo) error {
	if info.Mode().Perm()&0o077 != 0 {
		return errors.New("backup directory must be owner-only (0700)")
	}
	return nil
}
