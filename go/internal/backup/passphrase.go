package backup

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
)

const maxPassphraseFileBytes = 4096

// readOwnerOnlyFile reads a bounded secret from a regular, non-symlink file
// that on Unix must be owned by the invoking user and inaccessible to group
// and others (for example root-owned 0600). Errors never include file contents.
func readOwnerOnlyFile(path, kind string, maxBytes int) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("%s file path is empty", kind)
	}
	before, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("read %s file: %w", kind, err)
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("%s file must be a regular file, not a symlink, directory or device", kind)
	}
	if before.Size() <= 0 || before.Size() > int64(maxBytes) {
		return nil, fmt.Errorf("%s file must be between 1 and %d bytes", kind, maxBytes)
	}
	if err := checkSecretFilePlatform(kind, before); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read %s file: %w", kind, err)
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("read %s file: %w", kind, err)
	}
	if !os.SameFile(before, after) || !after.Mode().IsRegular() {
		return nil, fmt.Errorf("%s file changed while being opened", kind)
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
	if err != nil {
		return nil, fmt.Errorf("read %s file: %w", kind, err)
	}
	if len(raw) > maxBytes {
		zeroBytes(raw)
		return nil, fmt.Errorf("%s file exceeds %d bytes", kind, maxBytes)
	}
	return raw, nil
}

// ReadPassphraseFile reads a backup passphrase from a regular file. Trailing
// CR/LF characters are stripped (a single trailing newline is the common case);
// all other bytes, including spaces, are part of the passphrase.
//
// On Unix the file must be owned by the invoking user and must not be
// accessible by group or others (for example root-owned mode 0600). Symlinks,
// directories and devices are rejected. Errors never include file contents.
func ReadPassphraseFile(path string) ([]byte, error) {
	raw, err := readOwnerOnlyFile(path, "passphrase", maxPassphraseFileBytes)
	if err != nil {
		return nil, err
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

// readWebDAVPasswordFile reads a WebDAV password from an owner-only regular
// file, stripping trailing CR/LF. The password has no minimum length rule; an
// empty password is rejected by the WebDAV settings loader.
func readWebDAVPasswordFile(path string) ([]byte, error) {
	raw, err := readOwnerOnlyFile(path, "WebDAV password", maxPassphraseFileBytes)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimRight(raw, "\r\n")
	password := append([]byte(nil), trimmed...)
	zeroBytes(raw)
	if len(password) == 0 {
		zeroBytes(password)
		return nil, errors.New("WebDAV password file is empty")
	}
	return password, nil
}
