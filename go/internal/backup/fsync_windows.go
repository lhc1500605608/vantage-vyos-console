//go:build windows

package backup

// Windows cannot fsync a directory through os.File; the atomic rename is the
// durability boundary for the development-host unit tests.
func syncDirectory(string) error { return nil }
