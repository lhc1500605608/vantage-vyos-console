package backup

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vantage/internal/guard"
)

func TestCreateSourceSelection(t *testing.T) {
	store, infos := newTestStore(t, olderNative, targetNative)
	if len(infos) != 2 {
		t.Fatalf("expected 2 snapshots, got %d", len(infos))
	}
	older, latest := infos[0], infos[1]
	if older.Name == latest.Name {
		t.Fatal("snapshot names collide")
	}

	cases := []struct {
		name       string
		requested  string
		wantInfo   guard.SnapshotInfo
		wantNative string
	}{
		{"default latest", "", latest, targetNative},
		{"lkg.boot alias", "lkg.boot", latest, targetNative},
		{"explicit retained snapshot", older.Name, older, olderNative},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			output, result := createTestBackup(t, store, tc.requested, testPassphrase)
			if result.Snapshot != tc.wantInfo.Name || result.Fingerprint != tc.wantInfo.Fingerprint {
				t.Fatalf("result snapshot/fingerprint = %s/%s, want %s/%s", result.Snapshot, result.Fingerprint, tc.wantInfo.Name, tc.wantInfo.Fingerprint)
			}
			if result.ConfigBytes != len(tc.wantNative) {
				t.Fatalf("ConfigBytes = %d, want %d", result.ConfigBytes, len(tc.wantNative))
			}
			opened, err := openBackupData(mustReadFile(t, output), []byte(testPassphrase))
			if err != nil {
				t.Fatalf("open backup: %v", err)
			}
			if string(opened.Config) != tc.wantNative {
				t.Fatalf("backup contains the wrong snapshot configuration")
			}
			verified, err := VerifyFile(output, []byte(testPassphrase))
			if err != nil {
				t.Fatalf("VerifyFile: %v", err)
			}
			if verified.Snapshot != tc.wantInfo.Name || verified.Fingerprint != tc.wantInfo.Fingerprint {
				t.Fatalf("verified metadata = %s/%s, want %s/%s", verified.Snapshot, verified.Fingerprint, tc.wantInfo.Name, tc.wantInfo.Fingerprint)
			}
		})
	}

	// A name that is not retained is refused, as are traversal attempts and
	// non-snapshot names.
	for _, bad := range []string{"lkg-20990101T000000.000000000Z-doesnotexist.boot", "../lkg-x.boot", "evil", "tx-pre-abc.boot", "lkg-../x.boot"} {
		output := filepath.Join(t.TempDir(), "bad.vngbk")
		_, err := Create(context.Background(), CreateOptions{Store: store, Snapshot: bad, Output: output, Passphrase: []byte(testPassphrase), KDF: fastKDF()})
		if err == nil {
			t.Errorf("Create with source %q succeeded, want error", bad)
		}
		if _, statErr := os.Stat(output); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("Create with bad source %q left an output file", bad)
		}
	}

	// The requested name is passed through unchanged to the source.
	src := &fakeSource{
		info: guard.SnapshotInfo{Name: "lkg-20261229T120000.000000000Z-abc.boot", Fingerprint: fpOf("x")},
		data: []byte("system {\n    host-name x\n}\n"),
	}
	output := filepath.Join(t.TempDir(), "passthrough.vngbk")
	if _, err := Create(context.Background(), CreateOptions{Store: src, Snapshot: "lkg-20261229T120000.000000000Z-abc.boot", Output: output, Passphrase: []byte(testPassphrase), KDF: fastKDF()}); err != nil {
		t.Fatalf("Create with fake source: %v", err)
	}
	if src.calls != 1 || src.last != "lkg-20261229T120000.000000000Z-abc.boot" {
		t.Fatalf("source call = %d name=%q", src.calls, src.last)
	}
}

func TestCreateRejectsInvalidInputsWithoutWriting(t *testing.T) {
	validName := "lkg-20261229T120000.000000000Z-abc.boot"
	validInfo := guard.SnapshotInfo{Name: validName, Fingerprint: fpOf("x")}
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()

	cases := []struct {
		name string
		ctx  context.Context
		opts func(output string) CreateOptions
		want string
	}{
		{"nil store", nil, func(output string) CreateOptions {
			return CreateOptions{Output: output, Passphrase: []byte(testPassphrase), KDF: fastKDF()}
		}, "requires a snapshot source"},
		{"short passphrase", nil, func(output string) CreateOptions {
			return CreateOptions{Store: &fakeSource{info: validInfo, data: []byte("cfg")}, Output: output, Passphrase: []byte("short"), KDF: fastKDF()}
		}, "at least 12"},
		{"whitespace passphrase", nil, func(output string) CreateOptions {
			return CreateOptions{Store: &fakeSource{info: validInfo, data: []byte("cfg")}, Output: output, Passphrase: []byte("            "), KDF: fastKDF()}
		}, "whitespace"},
		{"empty fingerprint", nil, func(output string) CreateOptions {
			return CreateOptions{Store: &fakeSource{info: guard.SnapshotInfo{Name: validName}, data: []byte("cfg")}, Output: output, Passphrase: []byte(testPassphrase), KDF: fastKDF()}
		}, "no valid recorded fingerprint"},
		{"short fingerprint", nil, func(output string) CreateOptions {
			return CreateOptions{Store: &fakeSource{info: guard.SnapshotInfo{Name: validName, Fingerprint: "abcd"}, data: []byte("cfg")}, Output: output, Passphrase: []byte(testPassphrase), KDF: fastKDF()}
		}, "no valid recorded fingerprint"},
		{"uppercase fingerprint", nil, func(output string) CreateOptions {
			return CreateOptions{Store: &fakeSource{info: guard.SnapshotInfo{Name: validName, Fingerprint: strings.ToUpper(fpOf("x"))}, data: []byte("cfg")}, Output: output, Passphrase: []byte(testPassphrase), KDF: fastKDF()}
		}, "no valid recorded fingerprint"},
		{"invalid snapshot name", nil, func(output string) CreateOptions {
			return CreateOptions{Store: &fakeSource{info: guard.SnapshotInfo{Name: "evil.boot", Fingerprint: fpOf("x")}, data: []byte("cfg")}, Output: output, Passphrase: []byte(testPassphrase), KDF: fastKDF()}
		}, "snapshot name"},
		{"empty snapshot data", nil, func(output string) CreateOptions {
			return CreateOptions{Store: &fakeSource{info: validInfo, data: nil}, Output: output, Passphrase: []byte(testPassphrase), KDF: fastKDF()}
		}, "source snapshot is empty"},
		{"source read error", nil, func(output string) CreateOptions {
			return CreateOptions{Store: &fakeSource{err: errors.New("disk on fire")}, Output: output, Passphrase: []byte(testPassphrase), KDF: fastKDF()}
		}, "read source snapshot"},
		{"invalid kdf", nil, func(output string) CreateOptions {
			return CreateOptions{Store: &fakeSource{info: validInfo, data: []byte("cfg")}, Output: output, Passphrase: []byte(testPassphrase), KDF: &KDFParams{N: 1, R: 8, P: 1, KeyLen: 32}}
		}, "unsupported kdf"},
		{"kdf memory limit", nil, func(output string) CreateOptions {
			return CreateOptions{Store: &fakeSource{info: validInfo, data: []byte("cfg")}, Output: output, Passphrase: []byte(testPassphrase), KDF: &KDFParams{N: 131072, R: 16, P: 1, KeyLen: 32}}
		}, "exceeds safety limit"},
		{"cancelled context", cancelCtx, func(output string) CreateOptions {
			return CreateOptions{Store: &fakeSource{info: validInfo, data: []byte("cfg")}, Output: output, Passphrase: []byte(testPassphrase), KDF: fastKDF()}
		}, "context canceled"},
		{"empty output", nil, func(string) CreateOptions {
			return CreateOptions{Store: &fakeSource{info: validInfo, data: []byte("cfg")}, Output: "  ", Passphrase: []byte(testPassphrase), KDF: fastKDF()}
		}, "output path is required"},
		{"output with newline", nil, func(output string) CreateOptions {
			return CreateOptions{Store: &fakeSource{info: validInfo, data: []byte("cfg")}, Output: output + "\n/x", Passphrase: []byte(testPassphrase), KDF: fastKDF()}
		}, "control characters"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			output := filepath.Join(dir, "out.vngbk")
			_, err := Create(tc.ctx, tc.opts(output))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want substring %q", err, tc.want)
			}
			if entries := dirEntries(t, dir); len(entries) != 0 {
				t.Fatalf("failed create left files behind: %v", entries)
			}
		})
	}
}

func TestCreateOutputExistsAndForce(t *testing.T) {
	store, _ := newTestStore(t, targetNative)
	dir := t.TempDir()
	output := filepath.Join(dir, "backup.vngbk")

	first, err := Create(context.Background(), CreateOptions{Store: store, Output: output, Passphrase: []byte(testPassphrase), Hostname: "vyos-lab", KDF: fastKDF()})
	if err != nil {
		t.Fatalf("first Create: %v", err)
	}
	original := mustReadFile(t, output)
	if first.FileBytes != len(original) {
		t.Fatalf("FileBytes mismatch")
	}

	// Without Force an existing output is never touched.
	_, err = Create(context.Background(), CreateOptions{Store: store, Output: output, Passphrase: []byte(testPassphrase), Hostname: "vyos-lab", KDF: fastKDF()})
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("overwrite without Force error = %v", err)
	}
	if bytes.Equal(mustReadFile(t, output), original) == false {
		t.Fatal("existing backup was modified without --force")
	}

	// With Force the output is atomically replaced with a fresh ciphertext.
	if _, err := Create(context.Background(), CreateOptions{Store: store, Output: output, Passphrase: []byte(testPassphrase), Hostname: "vyos-lab", KDF: fastKDF(), Force: true}); err != nil {
		t.Fatalf("forced Create: %v", err)
	}
	replaced := mustReadFile(t, output)
	if bytes.Equal(replaced, original) {
		t.Fatal("forced backup did not change the file (salt/nonce should be fresh)")
	}
	if _, err := VerifyFile(output, []byte(testPassphrase)); err != nil {
		t.Fatalf("VerifyFile after forced overwrite: %v", err)
	}
	if entries := dirEntries(t, dir); len(entries) != 1 {
		t.Fatalf("unexpected temp files after forced overwrite: %v", entries)
	}

	// The output path being a directory is always refused.
	subdir := filepath.Join(dir, "adir")
	if err := os.Mkdir(subdir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Create(context.Background(), CreateOptions{Store: store, Output: subdir, Passphrase: []byte(testPassphrase), KDF: fastKDF(), Force: true}); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Fatalf("directory output error = %v", err)
	}
}

func TestCreateRejectsOversizedSnapshot(t *testing.T) {
	validName := "lkg-20261229T120000.000000000Z-abc.boot"
	src := &fakeSource{info: guard.SnapshotInfo{Name: validName, Fingerprint: fpOf("big")}, data: make([]byte, MaxConfigBytes+1)}
	dir := t.TempDir()
	output := filepath.Join(dir, "big.vngbk")
	_, err := Create(context.Background(), CreateOptions{Store: src, Output: output, Passphrase: []byte(testPassphrase), KDF: fastKDF()})
	if err == nil || !strings.Contains(err.Error(), "exceeds the backup limit") {
		t.Fatalf("oversized snapshot error = %v", err)
	}
	if entries := dirEntries(t, dir); len(entries) != 0 {
		t.Fatalf("oversized create left files behind: %v", entries)
	}
}

func TestCreateRandomFailure(t *testing.T) {
	store, _ := newTestStore(t, targetNative)
	dir := t.TempDir()
	output := filepath.Join(dir, "out.vngbk")
	_, err := Create(context.Background(), CreateOptions{Store: store, Output: output, Passphrase: []byte(testPassphrase), Rand: failingReader{}, KDF: fastKDF()})
	if err == nil || !strings.Contains(err.Error(), "generate backup salt") {
		t.Fatalf("random failure error = %v", err)
	}
	if entries := dirEntries(t, dir); len(entries) != 0 {
		t.Fatalf("failed create left files behind: %v", entries)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("entropy source unavailable") }
