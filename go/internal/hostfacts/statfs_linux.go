//go:build linux

package hostfacts

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// systemStatFS is the default StatFSFunc on Linux: statfs(2) on the local
// filesystem holding path.
func systemStatFS(path string) (StatFSInfo, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return StatFSInfo{}, err
	}
	if st.Bsize <= 0 {
		return StatFSInfo{}, fmt.Errorf("invalid block size %d", int64(st.Bsize))
	}
	return StatFSInfo{
		Blocks:    uint64(st.Blocks),
		Bfree:     uint64(st.Bfree),
		Bavail:    uint64(st.Bavail),
		Files:     uint64(st.Files),
		Ffree:     uint64(st.Ffree),
		BlockSize: uint64(st.Bsize),
	}, nil
}
