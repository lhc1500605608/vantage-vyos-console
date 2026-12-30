package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func createTestArchive(t *testing.T, store SnapshotSource, name, passphrase string) (string, CreateResult) {
	t.Helper()
	output := filepath.Join(t.TempDir(), name)
	result, err := CreateArchive(context.Background(), CreateOptions{
		Store:      store,
		Snapshot:   "",
		Output:     output,
		Passphrase: []byte(passphrase),
		Hostname:   "vyos-lab",
		Now:        fixedNow,
		KDF:        fastKDF(),
	})
	if err != nil {
		t.Fatalf("CreateArchive: %v", err)
	}
	return output, result
}

func readArchiveMembers(t *testing.T, data []byte) (ArchiveManifest, map[string][]byte) {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	members := map[string][]byte{}
	var manifest ArchiveManifest
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar.Next: %v", err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("read tar member %s: %v", hdr.Name, err)
		}
		members[hdr.Name] = body
		if hdr.Name == ArchiveManifestName {
			if err := json.Unmarshal(body, &manifest); err != nil {
				t.Fatalf("decode manifest: %v", err)
			}
		}
	}
	return manifest, members
}

type tarMember struct {
	name     string
	typeflag byte
	body     []byte
	linkname string
}

func buildTarGz(t *testing.T, members []tarMember) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, member := range members {
		hdr := &tar.Header{
			Name:     member.name,
			Mode:     0o600,
			Typeflag: member.typeflag,
			Size:     int64(len(member.body)),
			Linkname: member.linkname,
			ModTime:  testNowTime,
			Format:   tar.FormatUSTAR,
		}
		if member.typeflag != tar.TypeReg {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write header %s: %v", member.name, err)
		}
		if hdr.Size > 0 {
			if _, err := tw.Write(member.body); err != nil {
				t.Fatalf("write member %s: %v", member.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	return buf.Bytes()
}

func archiveManifestJSON(t *testing.T, manifest ArchiveManifest) []byte {
	t.Helper()
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	return raw
}

func TestCreateArchiveFormatInspectAndVerify(t *testing.T) {
	store, _ := newTestStore(t, targetNative)
	path, result := createTestArchive(t, store, "consolidated.tar.gz", testPassphrase)
	if result.Container != ContainerArchive || result.Version != ArchiveVersion || result.Output != path || result.ConfigBytes != len(targetNative) {
		t.Fatalf("unexpected CreateArchive result: %+v", result)
	}
	data := mustReadFile(t, path)
	if int64(len(data)) != int64(result.FileBytes) {
		t.Fatalf("FileBytes=%d, file size=%d", result.FileBytes, len(data))
	}
	if !isGzipData(data) || bytes.Contains(data, []byte(configCanary)) || bytes.Contains(data, []byte(testPassphrase)) || bytes.Contains(data, []byte("plaintext-password")) {
		t.Fatal("archive must be gzip ciphertext without plaintext or passphrase")
	}
	if runtime.GOOS != "windows" {
		if mode := fileMode(t, path); mode != 0o600 {
			t.Fatalf("archive mode = %04o, want 0600", mode)
		}
	}

	// Structure: exactly one manifest and one encrypted router-config payload.
	manifest, members := readArchiveMembers(t, data)
	if len(members) != 2 {
		t.Fatalf("archive members = %v, want manifest + router-config payload", len(members))
	}
	if _, ok := members[ArchiveManifestName]; !ok {
		t.Fatal("archive manifest missing")
	}
	payload, ok := members[ArchiveConfigPayloadName]
	if !ok || !bytes.HasPrefix(payload, []byte(FileMagic)) {
		t.Fatal("router-config payload is missing or not an encrypted legacy envelope")
	}
	if manifest.Kind != ArchiveKind || manifest.FormatVersion != ArchiveVersion || manifest.DatabaseIncluded ||
		manifest.RestorePolicy != ArchiveRestorePolicy || manifest.Encryption != ArchiveEncryption ||
		len(manifest.Payloads) != 1 || manifest.Payloads[0].Type != PayloadTypeRouterConfig ||
		manifest.Payloads[0].Name != ArchiveConfigPayloadName || !manifest.Payloads[0].Encrypted ||
		manifest.Payloads[0].Size != int64(len(payload)) {
		t.Fatalf("unexpected archive manifest: %+v", manifest)
	}
	sum := sha256.Sum256(payload)
	if manifest.Payloads[0].SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("manifest payload checksum does not match the payload")
	}
	if manifest.Snapshot != result.Snapshot || manifest.SourceFingerprint != result.Fingerprint || manifest.Hostname != result.Hostname || !manifest.CreatedAt.Equal(result.CreatedAt) {
		t.Fatalf("manifest metadata mismatch: %+v vs %+v", manifest, result)
	}
	rawManifest, _ := json.Marshal(manifest)
	for _, forbidden := range []string{configCanary, testPassphrase, "plaintext-password", "BEGIN", "PRIVATE KEY"} {
		if bytes.Contains(rawManifest, []byte(forbidden)) {
			t.Fatalf("archive manifest contains forbidden plaintext %q", forbidden)
		}
	}

	// Inspect without a passphrase.
	info, err := InspectFile(path)
	if err != nil {
		t.Fatalf("InspectFile: %v", err)
	}
	if info.Container != ContainerArchive || info.Version != ArchiveVersion || info.Snapshot != result.Snapshot ||
		info.Fingerprint != result.Fingerprint || info.Hostname != result.Hostname || !info.CreatedAt.Equal(result.CreatedAt) ||
		info.DatabaseIncluded || len(info.Payloads) != 1 || info.Payloads[0] != PayloadTypeRouterConfig || info.Size != int64(len(data)) {
		t.Fatalf("unexpected archive InspectFile: %+v", info)
	}

	// Verify decrypts and authenticates the inner payload.
	verified, err := VerifyFile(path, []byte(testPassphrase))
	if err != nil {
		t.Fatalf("VerifyFile archive: %v", err)
	}
	if verified.Metadata.Container != ContainerArchive || verified.Metadata.Version != ArchiveVersion ||
		verified.Metadata.Snapshot != result.Snapshot || verified.Metadata.Fingerprint != result.Fingerprint ||
		verified.Metadata.Hostname != result.Hostname || !verified.Metadata.CreatedAt.Equal(result.CreatedAt) ||
		verified.Metadata.ConfigBytes != len(targetNative) || verified.Metadata.FileBytes != len(data) ||
		verified.Metadata.DatabaseIncluded || len(verified.Metadata.Payloads) != 1 || verified.Metadata.Payloads[0] != PayloadTypeRouterConfig {
		t.Fatalf("unexpected archive metadata: %+v", verified.Metadata)
	}
	opened, err := openBackupData(data, []byte(testPassphrase))
	if err != nil {
		t.Fatalf("openBackupData archive: %v", err)
	}
	if opened.Container != ContainerArchive || opened.Archive == nil || string(opened.Config) != targetNative || opened.Archive.DatabaseIncluded {
		t.Fatalf("unexpected opened archive: container=%q archive=%+v configMatch=%v", opened.Container, opened.Archive, string(opened.Config) == targetNative)
	}
	zeroBytes(opened.Config)

	if _, err := VerifyFile(path, []byte(otherPassphrase)); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrong passphrase error = %v, want ErrDecrypt", err)
	}
	if _, err := openBackupData(data, []byte(otherPassphrase)); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("openBackupData wrong passphrase error = %v, want ErrDecrypt", err)
	}

	// Legacy containers remain supported and report their container honestly.
	legacyPath, legacyResult := createTestBackup(t, store, "", testPassphrase)
	if legacyResult.Container != ContainerLegacy {
		t.Fatalf("legacy CreateResult.Container = %q, want vngbak", legacyResult.Container)
	}
	legacyInfo, err := InspectFile(legacyPath)
	if err != nil || legacyInfo.Container != ContainerLegacy || legacyInfo.DatabaseIncluded || len(legacyInfo.Payloads) != 1 {
		t.Fatalf("legacy InspectFile: %+v err=%v", legacyInfo, err)
	}
	legacyVerified, err := VerifyFile(legacyPath, []byte(testPassphrase))
	if err != nil || legacyVerified.Metadata.Container != ContainerLegacy || legacyVerified.Metadata.DatabaseIncluded {
		t.Fatalf("legacy VerifyFile: %+v err=%v", legacyVerified, err)
	}

	// Extension/content magic mismatches are refused.
	wrongExt := filepath.Join(t.TempDir(), "archive.vngbak")
	if err := os.WriteFile(wrongExt, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFile(wrongExt, []byte(testPassphrase)); err == nil || !strings.Contains(err.Error(), ".tar.gz") {
		t.Fatalf("archive with .vngbak extension error = %v", err)
	}
	if _, err := InspectFile(wrongExt); err == nil || !strings.Contains(err.Error(), ".tar.gz") {
		t.Fatalf("InspectFile archive with .vngbak extension error = %v", err)
	}
	legacyData := mustReadFile(t, legacyPath)
	wrongExt2 := filepath.Join(t.TempDir(), "legacy.tar.gz")
	if err := os.WriteFile(wrongExt2, legacyData, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFile(wrongExt2, []byte(testPassphrase)); err == nil || !strings.Contains(err.Error(), ".tar.gz") {
		t.Fatalf("legacy with .tar.gz extension error = %v", err)
	}
	// Legacy files keep accepting historical suffixes such as .vngbk.
	if _, err := VerifyFile(legacyPath, []byte(testPassphrase)); err != nil {
		t.Fatalf("legacy .vngbk-style path should keep verifying: %v", err)
	}
}

func TestCreateArchiveOutputRules(t *testing.T) {
	store, _ := newTestStore(t, targetNative)
	output := filepath.Join(t.TempDir(), "not-an-archive.vngbak")
	if _, err := CreateArchive(context.Background(), CreateOptions{Store: store, Output: output, Passphrase: []byte(testPassphrase), KDF: fastKDF()}); err == nil || !strings.Contains(err.Error(), ".tar.gz") {
		t.Fatalf("CreateArchive with .vngbak output error = %v", err)
	}
	if _, err := os.Lstat(output); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected CreateArchive created output: %v", err)
	}
	path := filepath.Join(t.TempDir(), "existing.tar.gz")
	if err := os.WriteFile(path, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateArchive(context.Background(), CreateOptions{Store: store, Output: path, Passphrase: []byte(testPassphrase), KDF: fastKDF()}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("CreateArchive over existing output error = %v", err)
	}
	if got := string(mustReadFile(t, path)); got != "existing" {
		t.Fatalf("existing output was modified: %q", got)
	}
	if _, err := CreateArchive(context.Background(), CreateOptions{Store: store, Output: path, Passphrase: []byte(testPassphrase), KDF: fastKDF(), Force: true}); err != nil {
		t.Fatalf("CreateArchive --force: %v", err)
	}
	if _, err := VerifyFile(path, []byte(testPassphrase)); err != nil {
		t.Fatalf("forced archive does not verify: %v", err)
	}
}

func TestArchiveRestoreAndTamperDetection(t *testing.T) {
	output, store, backend := newRestoreFixture(t)
	_ = output
	archivePath := filepath.Join(t.TempDir(), "vi-restore.tar.gz")
	if _, err := CreateArchive(context.Background(), CreateOptions{
		Store: store, Output: archivePath, Passphrase: []byte(testPassphrase),
		Hostname: "vyos-lab", Now: fixedNow, KDF: fastKDF(),
	}); err != nil {
		t.Fatalf("CreateArchive fixture: %v", err)
	}
	opts := testRestoreOptions(t, archivePath, store, backend)
	result, err := Restore(context.Background(), opts)
	if err != nil {
		t.Fatalf("Restore archive: %v", err)
	}
	if !result.Confirmed || !result.Saved || result.Container != ContainerArchive || result.DatabaseIncluded ||
		len(result.Payloads) != 1 || result.Payloads[0] != PayloadTypeRouterConfig || result.Fingerprint != fpTargetConfig {
		t.Fatalf("unexpected archive restore result: %+v", result)
	}
	wantEvents := []string{"capture:current", "load:target", "capture:target", "confirm", "save"}
	if got := backend.callEvents(); strings.Join(got, ",") != strings.Join(wantEvents, ",") {
		t.Fatalf("backend events = %v, want %v", got, wantEvents)
	}

	// Build tampered variants and confirm none reaches the backend.
	archiveData := mustReadFile(t, archivePath)
	manifest, members := readArchiveMembers(t, archiveData)
	payload := members[ArchiveConfigPayloadName]

	// 1. Ciphertext tamper with a matching manifest checksum: GCM must reject it.
	badPayload := append([]byte(nil), payload...)
	badPayload[len(badPayload)-1] ^= 0x01
	manifestBadPayload := manifest
	manifestBadPayload.Payloads = []ArchivePayload{manifest.Payloads[0]}
	sum := sha256.Sum256(badPayload)
	manifestBadPayload.Payloads[0].SHA256 = hex.EncodeToString(sum[:])
	tamperedGCM := buildTarGz(t, []tarMember{
		{name: ArchiveManifestName, typeflag: tar.TypeReg, body: archiveManifestJSON(t, manifestBadPayload)},
		{name: ArchiveConfigPayloadName, typeflag: tar.TypeReg, body: badPayload},
	})

	// 2. Payload changed without updating the manifest: checksum mismatch.
	tamperedChecksum := buildTarGz(t, []tarMember{
		{name: ArchiveManifestName, typeflag: tar.TypeReg, body: archiveManifestJSON(t, manifest)},
		{name: ArchiveConfigPayloadName, typeflag: tar.TypeReg, body: badPayload},
	})

	// 3. Manifest metadata changed while the authenticated header stays the same.
	manifestHost := manifest
	manifestHost.Hostname = "evil-host"
	tamperedMetadata := buildTarGz(t, []tarMember{
		{name: ArchiveManifestName, typeflag: tar.TypeReg, body: archiveManifestJSON(t, manifestHost)},
		{name: ArchiveConfigPayloadName, typeflag: tar.TypeReg, body: payload},
	})

	tamperCases := []struct {
		name string
		data []byte
		gcm  bool
	}{
		{"gcm tamper", tamperedGCM, true},
		{"payload checksum mismatch", tamperedChecksum, false},
		{"manifest metadata mismatch", tamperedMetadata, false},
	}
	for _, tc := range tamperCases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "tampered.tar.gz")
			if err := os.WriteFile(path, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			_, verifyErr := VerifyFile(path, []byte(testPassphrase))
			if verifyErr == nil {
				t.Fatal("tampered archive verified")
			}
			if tc.gcm && !errors.Is(verifyErr, ErrDecrypt) {
				t.Fatalf("tampered ciphertext error = %v, want ErrDecrypt", verifyErr)
			}
			if strings.Contains(verifyErr.Error(), configCanary) || strings.Contains(verifyErr.Error(), testPassphrase) {
				t.Fatalf("verify error leaked secret material: %v", verifyErr)
			}
			// Restore must reject before touching the backend.
			backend2 := newFakeBackend(fpCurrentConfig, map[string]string{fpCurrentConfig: currentNative, fpTargetConfig: targetNative})
			_, restoreErr := Restore(context.Background(), testRestoreOptions(t, path, store, backend2))
			if restoreErr == nil || len(backend2.callEvents()) != 0 {
				t.Fatalf("tampered restore: err=%v events=%v", restoreErr, backend2.callEvents())
			}
			if tc.gcm && !errors.Is(restoreErr, ErrDecrypt) {
				t.Fatalf("tampered restore error = %v, want wrapping ErrDecrypt", restoreErr)
			}
		})
	}

	// 4. Wrong passphrase: GCM rejection with a generic error.
	wrongPass := testRestoreOptions(t, archivePath, store, newFakeBackend(fpCurrentConfig, map[string]string{fpCurrentConfig: currentNative, fpTargetConfig: targetNative}))
	wrongPass.Passphrase = []byte(otherPassphrase)
	if _, err := Restore(context.Background(), wrongPass); err == nil || !strings.Contains(err.Error(), "decryption failed") || strings.Contains(err.Error(), configCanary) {
		t.Fatalf("wrong passphrase restore error = %v", err)
	}
}

func TestArchiveTruncationAndTrailingData(t *testing.T) {
	store, _ := newTestStore(t, targetNative)
	path, _ := createTestArchive(t, store, "trunc.tar.gz", testPassphrase)
	original := mustReadFile(t, path)
	cases := []struct {
		name string
		data []byte
	}{
		{"empty", []byte{}},
		{"gzip header only", original[:2]},
		{"truncated in manifest", original[:len(original)/3]},
		{"truncated last byte", original[:len(original)-1]},
		{"trailing garbage", append(append([]byte(nil), original...), []byte("GARBAGE-TRAILING")...)},
		{"not gzip", []byte("plain text renamed to .tar.gz")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "broken.tar.gz")
			if err := os.WriteFile(p, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := VerifyFile(p, []byte(testPassphrase)); err == nil {
				t.Fatal("broken archive verified")
			}
			if _, err := InspectFile(p); err == nil {
				t.Fatal("broken archive inspected as valid")
			}
		})
	}
	// A flipped gzip trailer byte (CRC/ISIZE) is rejected even though the tar
	// content itself is intact.
	badTrailer := append([]byte(nil), original...)
	badTrailer[len(badTrailer)-1] ^= 0x01
	p := filepath.Join(t.TempDir(), "bad-trailer.tar.gz")
	if err := os.WriteFile(p, badTrailer, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFile(p, []byte(testPassphrase)); err == nil {
		t.Fatal("archive with a damaged gzip trailer verified")
	}
}

func TestArchiveRejectsTraversalAndUnsafeMembers(t *testing.T) {
	store, _ := newTestStore(t, targetNative)
	path, _ := createTestArchive(t, store, "good.tar.gz", testPassphrase)
	_, members := readArchiveMembers(t, mustReadFile(t, path))
	manifest, _ := readArchiveMembers(t, mustReadFile(t, path))
	goodPayload := members[ArchiveConfigPayloadName]
	goodManifest := archiveManifestJSON(t, manifest)

	// Run inside an empty directory to prove nothing is extracted to disk.
	work := t.TempDir()
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(work); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldWD) })

	manifestBytes := func(m ArchiveManifest) []byte { return archiveManifestJSON(t, m) }
	// Sanity: the rebuilt good archive verifies.
	good := buildTarGz(t, []tarMember{
		{name: ArchiveManifestName, typeflag: tar.TypeReg, body: goodManifest},
		{name: ArchiveConfigPayloadName, typeflag: tar.TypeReg, body: goodPayload},
	})
	if _, err := openBackupData(good, []byte(testPassphrase)); err != nil {
		t.Fatalf("rebuilt archive does not verify: %v", err)
	}

	traversal := buildTarGz(t, []tarMember{
		{name: ArchiveManifestName, typeflag: tar.TypeReg, body: goodManifest},
		{name: ArchiveConfigPayloadName, typeflag: tar.TypeReg, body: goodPayload},
		{name: "../escape.txt", typeflag: tar.TypeReg, body: []byte("escaped")},
	})
	absolute := buildTarGz(t, []tarMember{
		{name: ArchiveManifestName, typeflag: tar.TypeReg, body: goodManifest},
		{name: "/etc/passwd", typeflag: tar.TypeReg, body: []byte("root:x:0:0")},
	})
	symlink := buildTarGz(t, []tarMember{
		{name: ArchiveManifestName, typeflag: tar.TypeReg, body: goodManifest},
		{name: ArchiveConfigPayloadName, typeflag: tar.TypeSymlink, linkname: "/etc/passwd"},
	})
	hardlink := buildTarGz(t, []tarMember{
		{name: ArchiveManifestName, typeflag: tar.TypeReg, body: goodManifest},
		{name: ArchiveConfigPayloadName, typeflag: tar.TypeLink, linkname: "/etc/passwd"},
	})
	directory := buildTarGz(t, []tarMember{
		{name: ArchiveManifestName, typeflag: tar.TypeReg, body: goodManifest},
		{name: ArchiveConfigPayloadName, typeflag: tar.TypeDir},
	})
	device := buildTarGz(t, []tarMember{
		{name: ArchiveManifestName, typeflag: tar.TypeReg, body: goodManifest},
		{name: ArchiveConfigPayloadName, typeflag: tar.TypeChar, body: []byte{}},
	})
	duplicateManifest := buildTarGz(t, []tarMember{
		{name: ArchiveManifestName, typeflag: tar.TypeReg, body: goodManifest},
		{name: ArchiveManifestName, typeflag: tar.TypeReg, body: goodManifest},
	})
	payloadFirst := buildTarGz(t, []tarMember{
		{name: ArchiveConfigPayloadName, typeflag: tar.TypeReg, body: goodPayload},
		{name: ArchiveManifestName, typeflag: tar.TypeReg, body: goodManifest},
	})

	badManifestCases := map[string]ArchiveManifest{}
	// Unknown JSON field.
	badManifestCases["unknown field"] = manifest
	// Version 2.
	m := manifest
	m.FormatVersion = 2
	badManifestCases["version 2"] = m
	m = manifest
	m.DatabaseIncluded = true
	badManifestCases["database included"] = m
	m = manifest
	m.Payloads = []ArchivePayload{{Name: "vantage-db.vngdb", Type: "vantage-db", Size: int64(len(goodPayload)), SHA256: manifest.Payloads[0].SHA256, Encrypted: true}}
	badManifestCases["database payload"] = m
	m = manifest
	m.Payloads = []ArchivePayload{{Name: ArchiveConfigPayloadName, Type: PayloadTypeRouterConfig, Size: int64(len(goodPayload)), SHA256: manifest.Payloads[0].SHA256, Encrypted: false}}
	badManifestCases["unencrypted payload"] = m
	m = manifest
	m.Payloads = []ArchivePayload{{Name: ArchiveConfigPayloadName, Type: PayloadTypeRouterConfig, Size: int64(MaxBackupBytes) + 1, SHA256: manifest.Payloads[0].SHA256, Encrypted: true}}
	badManifestCases["oversized payload"] = m
	m = manifest
	m.Payloads = []ArchivePayload{{Name: ArchiveConfigPayloadName, Type: PayloadTypeRouterConfig, Size: int64(len(goodPayload)), SHA256: "not-a-checksum", Encrypted: true}}
	badManifestCases["bad checksum field"] = m
	m = manifest
	m.Snapshot = "../evil.boot"
	badManifestCases["bad snapshot"] = m
	m = manifest
	m.Payloads = nil
	badManifestCases["no payloads"] = m
	m = manifest
	m.RestorePolicy = "everything"
	badManifestCases["bad restore policy"] = m
	m = manifest
	m.Payloads = []ArchivePayload{manifest.Payloads[0], manifest.Payloads[0]}
	badManifestCases["duplicate payload declaration"] = m

	cases := map[string][]byte{
		"path traversal":     traversal,
		"absolute path":      absolute,
		"symlink member":     symlink,
		"hardlink member":    hardlink,
		"directory member":   directory,
		"device member":      device,
		"duplicate manifest": duplicateManifest,
		"payload first":      payloadFirst,
	}
	for name, m := range badManifestCases {
		raw := manifestBytes(m)
		if name == "unknown field" {
			raw = append([]byte(`{"unexpected":true,`), goodManifest[1:]...)
		}
		cases[name] = buildTarGz(t, []tarMember{
			{name: ArchiveManifestName, typeflag: tar.TypeReg, body: raw},
			{name: ArchiveConfigPayloadName, typeflag: tar.TypeReg, body: goodPayload},
		})
	}

	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			// parseArchiveData must reject every case; Verify must also reject.
			if _, err := openBackupData(data, []byte(testPassphrase)); err == nil {
				t.Fatalf("unsafe archive %q was accepted", name)
			}
			if _, err := parseArchiveData(data); err == nil {
				t.Fatalf("parseArchiveData accepted unsafe archive %q", name)
			}
		})
	}
	// Verify nothing was extracted into the working directory.
	entries, err := os.ReadDir(work)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("archive parsing extracted files: %v", names)
	}
}

func TestListAndVerifyAllMixedLegacyAndArchive(t *testing.T) {
	store, _ := newTestStore(t, targetNative)
	dir := t.TempDir()
	// One legacy managed backup created explicitly with the legacy Create.
	legacyName := "vantage-backup-20260101T000000Z-aaaaaaaaaaaa.vngbak"
	legacyPath := filepath.Join(dir, legacyName)
	legacyResult, err := Create(context.Background(), CreateOptions{
		Store: store, Output: legacyPath, Passphrase: []byte(testPassphrase),
		Hostname: "vyos-lab", Now: fixedNow, KDF: fastKDF(),
	})
	if err != nil {
		t.Fatalf("legacy Create: %v", err)
	}
	// One new archive written by Run.
	archiveResult := runManagedAt(t, store, dir, 2, false, testNowTime.Add(time.Minute))
	if !IsArchiveManagedName(archiveResult.Name) || archiveResult.Container != ContainerArchive {
		t.Fatalf("Run did not create an archive: %+v", archiveResult)
	}
	manifest, exists, err := ReadManifest(dir)
	if err != nil || !exists {
		t.Fatalf("ReadManifest: exists=%v err=%v", exists, err)
	}
	// Add the legacy file to the manifest (simulating a pre-upgrade managed dir).
	manifest.Entries = append(manifest.Entries, ManifestEntry{
		Name: legacyName, Size: int64(legacyResult.FileBytes), CreatedAt: legacyResult.CreatedAt.UTC(),
		Snapshot: legacyResult.Snapshot, Fingerprint: legacyResult.Fingerprint, Hostname: legacyResult.Hostname,
		FormatVersion: FormatVersion, Container: ContainerLegacy,
	})
	sortManifestEntries(manifest.Entries)
	if err := writeManifest(dir, manifest, testNowTime.Add(2*time.Minute)); err != nil {
		t.Fatalf("writeManifest: %v", err)
	}
	if _, _, err := ReadManifest(dir); err != nil {
		t.Fatalf("mixed manifest should validate: %v", err)
	}

	listed, err := ListBackups(dir)
	if err != nil || len(listed.Entries) != 2 {
		t.Fatalf("ListBackups mixed: %+v err=%v", listed, err)
	}
	containers := map[string]string{}
	for _, entry := range listed.Entries {
		if entry.Info == nil || entry.Err != "" {
			t.Fatalf("list entry invalid: %+v", entry)
		}
		containers[entry.Name] = entry.Info.Container
	}
	if containers[legacyName] != ContainerLegacy || containers[archiveResult.Name] != ContainerArchive {
		t.Fatalf("unexpected containers: %+v", containers)
	}
	verified, err := VerifyAll(dir, []byte(testPassphrase))
	if err != nil || verified.OK != 2 || verified.Failed != 0 {
		t.Fatalf("VerifyAll mixed: %+v err=%v", verified, err)
	}

	// Prune keeps the newest one (the archive) and deletes the older tracked
	// legacy file only after its legacy magic checks out.
	pruned, err := Prune(PruneOptions{OutputDir: dir, Keep: 1})
	if err != nil || len(pruned.Removed) != 1 || pruned.Removed[0] != legacyName || pruned.Kept != 1 {
		t.Fatalf("Prune mixed: %+v err=%v", pruned, err)
	}
	if _, err := os.Lstat(legacyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy backup was not pruned: %v", err)
	}
	if _, err := os.Lstat(archiveResult.File); err != nil {
		t.Fatalf("new archive was pruned: %v", err)
	}

	// Manifest validation rejects a container that disagrees with the suffix.
	bad := manifest.Entries[0]
	bad.Name = "vantage-backup-20260101T000000Z-bbbbbbbbbbbb.vngbak"
	bad.Container = ContainerArchive
	if err := validateManifestEntry(bad); err == nil {
		t.Fatal("manifest entry with mismatched container was accepted")
	}
}
