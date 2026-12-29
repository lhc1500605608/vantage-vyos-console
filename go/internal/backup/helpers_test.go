package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vantage/internal/guard"
	"vantage/internal/vyos"
)

const (
	testPassphrase  = "correct-horse-battery-staple"
	otherPassphrase = "another-long-test-passphrase"
	// configCanary must never appear in ciphertext, CLI output or errors.
	configCanary = "PLAINTEXT-CANARY-DO-NOT-LEAK-7f3a"
)

var (
	testNowTime = time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

	targetNative = "interfaces {\n" +
		"    ethernet eth0 {\n" +
		"        address dhcp\n" +
		"        hw-id 52:54:00:aa:bb:01\n" +
		"    }\n" +
		"}\n" +
		"system {\n" +
		"    host-name vyos-lab\n" +
		"    login {\n" +
		"        user admin {\n" +
		"            authentication {\n" +
		"                plaintext-password '" + configCanary + "'\n" +
		"            }\n" +
		"        }\n" +
		"    }\n" +
		"}\n"

	olderNative = "system {\n    host-name older-lkg\n}\n"
)

// fpOf returns a realistic lower-case SHA-256 fingerprint for a label.
func fpOf(label string) string {
	sum := sha256.Sum256([]byte(label))
	return hex.EncodeToString(sum[:])
}

func fastKDF() *KDFParams {
	return &KDFParams{N: 16384, R: 8, P: 1, KeyLen: 32}
}

func fixedNow() time.Time { return testNowTime }

func mustPromote(t *testing.T, store *guard.Store, native, fingerprint, txID string, at time.Time) guard.SnapshotInfo {
	t.Helper()
	info, err := store.Promote(vyos.Snapshot{
		Fingerprint:  fingerprint,
		Commands:     []byte("# commands sidecar for " + fingerprint + "\n"),
		ConfigNative: []byte(native),
	}, txID, at)
	if err != nil {
		t.Fatalf("promote snapshot: %v", err)
	}
	return info
}

// newTestStore creates a real guardd Store in t.TempDir and promotes the
// given native snapshots in order (oldest first). The last one becomes LKG.
func newTestStore(t *testing.T, natives ...string) (*guard.Store, []guard.SnapshotInfo) {
	t.Helper()
	store, err := guard.OpenStore(t.TempDir())
	if err != nil {
		t.Fatalf("open guard store: %v", err)
	}
	infos := make([]guard.SnapshotInfo, 0, len(natives))
	base := time.Unix(1800000000, 0).UTC()
	for i, native := range natives {
		txID := "backup-test-" + string(rune('a'+i))
		info := mustPromote(t, store, native, fpOf(native), txID, base.Add(time.Duration(i)*time.Minute))
		infos = append(infos, info)
	}
	return store, infos
}

// createTestBackup creates a backup of the latest snapshot in store with the
// fast KDF and returns its path and CreateResult.
func createTestBackup(t *testing.T, store SnapshotSource, name, passphrase string) (string, CreateResult) {
	t.Helper()
	output := filepath.Join(t.TempDir(), "vyos-backup.vngbk")
	result, err := Create(nil, CreateOptions{
		Store:      store,
		Snapshot:   name,
		Output:     output,
		Passphrase: []byte(passphrase),
		Hostname:   "vyos-lab",
		Now:        fixedNow,
		KDF:        fastKDF(),
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	return output, result
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

func fileMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	return info.Mode().Perm()
}

// fakeSource is a SnapshotSource for failure and call-recording tests.
type fakeSource struct {
	info  guard.SnapshotInfo
	data  []byte
	err   error
	calls int
	last  string
}

func (f *fakeSource) ReadSnapshot(name string) (guard.SnapshotInfo, []byte, error) {
	f.calls++
	f.last = name
	if f.err != nil {
		return guard.SnapshotInfo{}, nil, f.err
	}
	return f.info, f.data, nil
}

func dirEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir %s: %v", dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func headerEndOffset(t *testing.T, data []byte) int {
	t.Helper()
	header, _, ciphertext, err := parseEnvelope(data)
	if err != nil {
		t.Fatalf("parseEnvelope: %v", err)
	}
	_ = header
	if len(ciphertext) == 0 {
		t.Fatal("ciphertext is empty")
	}
	return len(data) - len(ciphertext)
}

// replaceInHeader replaces old with new inside the header region only and
// requires that the header is still the same length.
func replaceInHeader(t *testing.T, data []byte, old, new string) []byte {
	t.Helper()
	end := headerEndOffset(t, data)
	if len(old) != len(new) {
		t.Fatalf("replacement lengths differ: %q vs %q", old, new)
	}
	headerEnd := len(data) - (len(data) - end) // end == start of ciphertext
	copyData := append([]byte(nil), data...)
	idx := strings.Index(string(copyData[:headerEnd]), old)
	if idx < 0 {
		t.Fatalf("header does not contain %q", old)
	}
	copy(copyData[idx:idx+len(old)], new)
	return copyData
}
