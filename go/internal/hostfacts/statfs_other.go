//go:build !linux

package hostfacts

import "errors"

// systemStatFS is unavailable outside Linux; disk usage stays nil (unknown)
// unless a StatFSFunc is injected.
func systemStatFS(string) (StatFSInfo, error) {
	return StatFSInfo{}, errors.New("statfs is not supported on this platform")
}
