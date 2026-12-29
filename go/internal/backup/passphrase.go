package backup

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
)

const maxPassphraseFileBytes = 4096

// ReadPassphraseFile reads a backup passphrase from a regular file. Trailing
// CR/LF characters are stripped (a single trailing newline is the common case);
// all other bytes, including spaces, are part of the passphrase.
//
// On Unix the file must be owned by the invoking user and must not be
// accessible by group or others (for example root-owned mode 0600). Symlinks,
// directories and devices are rejected. Errors never include file contents.
func ReadPassphraseFile(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("passphrase file path is empty")
	}
	before, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("read passphrase file: %w", err)
	}
	if !before.Mode().IsRegular() {
		return nil, errors.New("passphrase file must be a regular file, not a symlink, directory or device")
	}
	if before.Size() <= 0 || before.Size() > maxPassphraseFileBytes {
		return nil, fmt.Errorf("passphrase file must be between 1 and %d bytes", maxPassphraseFileBytes)
	}
	if err := checkPassphraseFilePlatform(path, before); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read passphrase file: %w", err)
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("read passphrase file: %w", err)
	}
	if !os.SameFile(before, after) || !after.Mode().IsRegular() {
		return nil, errors.New("passphrase file changed while being opened")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxPassphraseFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read passphrase file: %w", err)
	}
	if len(raw) > maxPassphraseFileBytes {
		zeroBytes(raw)
		return nil, fmt.Errorf("passphrase file exceeds %d bytes", maxPassphraseFileBytes)
	}
	trimmed := bytes.TrimRight(raw, "\r\n")
	passphrase := append([]byte(nil), trimmed...)
	zeroBytes(raw)
	if err := ValidatePassphrase(passphrase); err != nil {
		zeroBytes(passphrase)
		return nil, err
	}
	return passphrase, nil
}
