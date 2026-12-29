package backup

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
)

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// writeFileAtomic writes data to a temporary file in the destination
// directory, fsyncs it, applies perm, renames it over path and fsyncs the
// directory. The temporary name is random and removed on any failure.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	suffix, err := randomHex(8)
	if err != nil {
		return err
	}
	temp := filepath.Join(dir, "."+filepath.Base(path)+".tmp-"+suffix)
	f, err := os.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return fmt.Errorf("create temporary file: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(temp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write temporary file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync temporary file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temporary file: %w", err)
	}
	if err := os.Chmod(temp, perm); err != nil {
		return fmt.Errorf("secure temporary file: %w", err)
	}
	if err := os.Rename(temp, path); err != nil {
		return fmt.Errorf("commit file: %w", err)
	}
	cleanup = false
	if err := syncDirectory(dir); err != nil {
		return fmt.Errorf("sync output directory: %w", err)
	}
	return nil
}
