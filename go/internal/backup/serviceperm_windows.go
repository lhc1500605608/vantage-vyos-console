//go:build windows

package backup

import "os"

// Windows has no POSIX permission bits; file ACLs are inherited from the
// guardd data directory, which is protected by the installer.
func checkOwnerOnlyDir(os.FileInfo) error { return nil }
