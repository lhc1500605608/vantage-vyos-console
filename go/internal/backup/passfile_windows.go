//go:build windows

package backup

import "os"

// Windows file permission bits do not express POSIX ownership; tests on the
// development host only require a regular file.
func checkPassphraseFilePlatform(string, os.FileInfo) error { return nil }
