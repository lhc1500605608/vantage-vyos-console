//go:build !windows

package backup

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// checkPassphraseFilePlatform requires a single-user passphrase file: owned by
// the invoking user and not readable or writable by group or others.
func checkPassphraseFilePlatform(_ string, info os.FileInfo) error {
	mode := info.Mode().Perm()
	if mode&0o077 != 0 {
		return fmt.Errorf("passphrase file permissions %04o are too open; restrict it with chmod 600 (owner read/write only)", mode)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return errors.New("passphrase file must be owned by the user running vantage-ctl")
	}
	return nil
}
