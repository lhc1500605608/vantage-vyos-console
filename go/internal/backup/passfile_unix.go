//go:build !windows

package backup

import (
	"fmt"
	"os"
	"syscall"
)

// checkSecretFilePlatform requires a single-user secret file: owned by the
// invoking user and not readable or writable by group or others.
func checkSecretFilePlatform(kind string, info os.FileInfo) error {
	mode := info.Mode().Perm()
	if mode&0o077 != 0 {
		return fmt.Errorf("%s file permissions %04o are too open; restrict it with chmod 600 (owner read/write only)", kind, mode)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s file must be owned by the user running this command", kind)
	}
	return nil
}
