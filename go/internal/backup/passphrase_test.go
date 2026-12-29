package backup

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestValidatePassphrase(t *testing.T) {
	valid := []string{
		"correct-horse-battery-staple",
		"twelve chars",
		"pass phrase with spaces",
		"口令口令口令口令口令口令",
	}
	for _, pass := range valid {
		if err := ValidatePassphrase([]byte(pass)); err != nil {
			t.Errorf("ValidatePassphrase(%q) = %v, want nil", pass, err)
		}
	}
	invalid := map[string][]byte{
		"empty":            nil,
		"too short":        []byte("elevenchars"),
		"spaces only":      []byte("                "),
		"internal newline": []byte("longenoughpass\nsecond"),
		"NUL":              []byte("longenoughpass\x00x"),
		"tab":              []byte("longenoughpass\tx"),
		"invalid utf8":     {0xff, 0xfe, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k'},
		"over max bytes":   []byte(strings.Repeat("a", MaxPassphraseBytes+1)),
	}
	for name, pass := range invalid {
		if err := ValidatePassphrase(pass); err == nil {
			t.Errorf("%s: ValidatePassphrase accepted an invalid passphrase", name)
		}
	}
}

func writePassFile(t *testing.T, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "backup.pass")
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadPassphraseFile(t *testing.T) {
	path := writePassFile(t, testPassphrase+"\n", 0o600)
	got, err := ReadPassphraseFile(path)
	if err != nil {
		t.Fatalf("ReadPassphraseFile: %v", err)
	}
	if string(got) != testPassphrase {
		t.Fatalf("passphrase = %q, want trailing newline stripped", got)
	}

	crlf := writePassFile(t, testPassphrase+"\r\n\r\n", 0o600)
	if got, err := ReadPassphraseFile(crlf); err != nil || string(got) != testPassphrase {
		t.Fatalf("CRLF passphrase = %q, %v", got, err)
	}

	spaced := "  spaced passphrase  "
	spacePath := writePassFile(t, spaced+"\n", 0o600)
	if got, err := ReadPassphraseFile(spacePath); err != nil || string(got) != spaced {
		t.Fatalf("space passphrase = %q, %v (spaces must be preserved)", got, err)
	}

	bad := map[string]string{
		"empty file":         "",
		"only newline":       "\n",
		"short passphrase":   "short\n",
		"internal newline":   "longenoughpass\nsecond line\n",
		"control characters": "longenoughpass\x00tail\n",
	}
	for name, content := range bad {
		path := writePassFile(t, content, 0o600)
		if _, err := ReadPassphraseFile(path); err == nil {
			t.Errorf("%s: ReadPassphraseFile accepted invalid content", name)
		}
	}

	if _, err := ReadPassphraseFile(""); err == nil {
		t.Error("empty path accepted")
	}
	if _, err := ReadPassphraseFile(filepath.Join(t.TempDir(), "missing.pass")); err == nil {
		t.Error("missing file accepted")
	}
	if _, err := ReadPassphraseFile(t.TempDir()); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Errorf("directory passphrase error = %v", err)
	}

	if runtime.GOOS != "windows" {
		t.Run("too open permissions", func(t *testing.T) {
			open := writePassFile(t, testPassphrase+"\n", 0o644)
			_, err := ReadPassphraseFile(open)
			if err == nil || !strings.Contains(err.Error(), "too open") {
				t.Fatalf("0644 passphrase file error = %v", err)
			}
			if strings.Contains(err.Error(), testPassphrase) {
				t.Fatal("error leaked passphrase content")
			}
		})
		t.Run("symlink rejected", func(t *testing.T) {
			target := writePassFile(t, testPassphrase+"\n", 0o600)
			link := filepath.Join(t.TempDir(), "backup.pass.link")
			if err := os.Symlink(target, link); err != nil {
				t.Skipf("symlink not available: %v", err)
			}
			if _, err := ReadPassphraseFile(link); err == nil || !strings.Contains(err.Error(), "regular file") {
				t.Fatalf("symlink passphrase error = %v", err)
			}
		})
	}
}
