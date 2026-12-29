//go:build windows

package backup

// processAlive conservatively reports true on Windows so an existing lock file
// is never auto-removed; the operator removes a stale lock explicitly.
func processAlive(int) bool { return true }
