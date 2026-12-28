//go:build !windows

package guard

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

func syncDirectory(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Sync(); err != nil {
		if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EBADF) {
			return nil
		}
		return err
	}
	return nil
}

func updateLatestLink(snapshotsDir, targetName string) error {
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	temp := filepath.Join(snapshotsDir, ".lkg.boot.tmp-"+hex.EncodeToString(nonce[:]))
	if err := os.Symlink(targetName, temp); err != nil {
		return err
	}
	if err := os.Rename(temp, filepath.Join(snapshotsDir, "lkg.boot")); err != nil {
		_ = os.Remove(temp)
		return err
	}
	return syncDirectory(snapshotsDir)
}
