package backup

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestCreateAndVerifyRoundTrip(t *testing.T) {
	store, infos := newTestStore(t, olderNative, targetNative)
	latest := infos[len(infos)-1]

	dir := t.TempDir()
	output := filepath.Join(dir, "vyos-backup.vngbk")
	result, err := Create(nil, CreateOptions{
		Store:      store,
		Output:     output,
		Passphrase: []byte(testPassphrase),
		Hostname:   "vyos-lab",
		Now:        fixedNow,
		KDF:        fastKDF(),
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if result.Output != output || result.Version != FormatVersion || result.Snapshot != latest.Name ||
		result.Fingerprint != latest.Fingerprint || result.Hostname != "vyos-lab" ||
		!result.CreatedAt.Equal(testNowTime) || result.ConfigBytes != len(targetNative) {
		t.Fatalf("unexpected CreateResult: %+v", result)
	}
	if result.KDF != *fastKDF() {
		t.Fatalf("KDF = %+v, want %+v", result.KDF, *fastKDF())
	}

	data := mustReadFile(t, output)
	if result.FileBytes != len(data) {
		t.Fatalf("FileBytes = %d, file size = %d", result.FileBytes, len(data))
	}
	if string(data[:len(FileMagic)]) != FileMagic {
		t.Fatalf("file does not start with magic %q", FileMagic)
	}
	if bytes.Contains(data, []byte(configCanary)) || bytes.Contains(data, []byte("host-name vyos-lab")) {
		t.Fatal("plaintext configuration leaked into the encrypted backup file")
	}
	if bytes.Contains(data, []byte(testPassphrase)) {
		t.Fatal("passphrase leaked into the backup file")
	}
	if runtime.GOOS != "windows" {
		if mode := fileMode(t, output); mode != 0o600 {
			t.Fatalf("backup file mode = %04o, want 0600", mode)
		}
	}
	// Create must not leave any plaintext or temporary file next to the output.
	if entries := dirEntries(t, dir); len(entries) != 1 || entries[0] != "vyos-backup.vngbk" {
		t.Fatalf("unexpected files in output directory: %v", entries)
	}

	// Verify decrypts/authenticates in memory and reports metadata only.
	verified, err := VerifyFile(output, []byte(testPassphrase))
	if err != nil {
		t.Fatalf("VerifyFile: %v", err)
	}
	if verified.File != output || verified.Version != FormatVersion || verified.Cipher != CipherAES256GCM ||
		verified.KDF != *fastKDF() || verified.Snapshot != latest.Name || verified.Fingerprint != latest.Fingerprint ||
		verified.Hostname != "vyos-lab" || !verified.CreatedAt.Equal(testNowTime) ||
		verified.ConfigBytes != len(targetNative) || verified.FileBytes != len(data) {
		t.Fatalf("unexpected VerifyResult: %+v", verified)
	}
	if entries := dirEntries(t, dir); len(entries) != 1 || entries[0] != "vyos-backup.vngbk" {
		t.Fatalf("VerifyFile wrote unexpected files: %v", entries)
	}

	// Internal open returns the exact native configuration.
	opened, err := openBackupData(data, []byte(testPassphrase))
	if err != nil {
		t.Fatalf("openBackupData: %v", err)
	}
	if string(opened.Config) != targetNative {
		t.Fatal("decrypted configuration differs from the source snapshot")
	}
	if opened.Header.Salt == "" || opened.Header.Nonce == "" || opened.Header.SourceFingerprint != latest.Fingerprint {
		t.Fatalf("unexpected header: %+v", opened.Header)
	}
	salt, err := base64.RawURLEncoding.DecodeString(opened.Header.Salt)
	if err != nil || len(salt) != SaltLen {
		t.Fatalf("salt decoding: %v len=%d", err, len(salt))
	}
	nonce, err := base64.RawURLEncoding.DecodeString(opened.Header.Nonce)
	if err != nil || len(nonce) != NonceLen {
		t.Fatalf("nonce decoding: %v len=%d", err, len(nonce))
	}
	if opened.Meta.Fingerprint != latest.Fingerprint || opened.Meta.ConfigSize != len(targetNative) {
		t.Fatalf("unexpected payload meta: %+v", opened.Meta)
	}

	// A second backup of the same snapshot must use fresh salt and nonce.
	second := filepath.Join(dir, "second.vngbk")
	if _, err := Create(nil, CreateOptions{Store: store, Output: second, Passphrase: []byte(testPassphrase), Hostname: "vyos-lab", Now: fixedNow, KDF: fastKDF()}); err != nil {
		t.Fatalf("second Create: %v", err)
	}
	secondData := mustReadFile(t, second)
	secondOpened, err := openBackupData(secondData, []byte(testPassphrase))
	if err != nil {
		t.Fatalf("open second backup: %v", err)
	}
	if secondOpened.Header.Salt == opened.Header.Salt || secondOpened.Header.Nonce == opened.Header.Nonce {
		t.Fatal("salt/nonce were reused across backups")
	}
	if bytes.Equal(data, secondData) {
		t.Fatal("two backups of the same snapshot are byte-identical")
	}
}

func TestCreateUsesDefaultKDFParams(t *testing.T) {
	store, _ := newTestStore(t, targetNative)
	output := filepath.Join(t.TempDir(), "default-kdf.vngbk")
	result, err := Create(nil, CreateOptions{Store: store, Output: output, Passphrase: []byte(testPassphrase), Hostname: "vyos-lab", Now: fixedNow})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if result.KDF != DefaultKDFParams() {
		t.Fatalf("KDF = %+v, want default %+v", result.KDF, DefaultKDFParams())
	}
	verified, err := VerifyFile(output, []byte(testPassphrase))
	if err != nil {
		t.Fatalf("VerifyFile: %v", err)
	}
	if verified.KDF.N != DefaultScryptN || verified.KDF.R != DefaultScryptR || verified.KDF.P != DefaultScryptP || verified.KDF.KeyLen != KeyLen {
		t.Fatalf("verified KDF = %+v, want defaults", verified.KDF)
	}
}

func TestVerifyWrongPassphrase(t *testing.T) {
	store, _ := newTestStore(t, targetNative)
	output, _ := createTestBackup(t, store, "", testPassphrase)

	_, err := VerifyFile(output, []byte(otherPassphrase))
	if !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrong passphrase error = %v, want ErrDecrypt", err)
	}
	if strings.Contains(err.Error(), otherPassphrase) || strings.Contains(err.Error(), testPassphrase) {
		t.Fatal("error text leaks a passphrase")
	}
	// Valid passphrase still works after a failed attempt.
	if _, err := VerifyFile(output, []byte(testPassphrase)); err != nil {
		t.Fatalf("VerifyFile with correct passphrase after failure: %v", err)
	}
}

func TestVerifyTamperDetection(t *testing.T) {
	store, _ := newTestStore(t, targetNative)
	output, _ := createTestBackup(t, store, "", testPassphrase)
	original := mustReadFile(t, output)
	cipherStart := headerEndOffset(t, original)

	flip := func(data []byte, index int) []byte {
		copyData := append([]byte(nil), data...)
		copyData[index] ^= 0x01
		return copyData
	}
	replaceFirst := func(data []byte, old, new string) []byte {
		copyData := append([]byte(nil), data...)
		idx := bytes.Index(copyData, []byte(old))
		if idx < 0 {
			t.Fatalf("byte sequence %q not found", old)
		}
		copy(copyData[idx:idx+len(old)], []byte(new))
		return copyData
	}
	// flipHexAfter changes the first hex digit after a JSON prefix to another
	// valid lower-case hex digit, keeping the header length unchanged.
	flipHexAfter := func(data []byte, prefix string) []byte {
		copyData := append([]byte(nil), data...)
		idx := bytes.Index(copyData, []byte(prefix))
		if idx < 0 {
			t.Fatalf("prefix %q not found", prefix)
		}
		pos := idx + len(prefix)
		if copyData[pos] == '0' {
			copyData[pos] = '1'
		} else {
			copyData[pos] = '0'
		}
		return copyData
	}
	// changeBase64Char mutates the first character after a JSON prefix to a
	// different valid base64url character, keeping length and canonical form.
	changeBase64Char := func(data []byte, prefix string) []byte {
		copyData := append([]byte(nil), data...)
		idx := bytes.Index(copyData, []byte(prefix))
		if idx < 0 {
			t.Fatalf("prefix %q not found", prefix)
		}
		pos := idx + len(prefix)
		replacement := byte('A')
		if copyData[pos] == 'A' {
			replacement = 'B'
		}
		if pos >= cipherStart {
			t.Fatalf("prefix %q is not in header", prefix)
		}
		copyData[pos] = replacement
		return copyData
	}

	cases := []struct {
		name        string
		data        []byte
		wantErr     string
		wantDecrypt bool
	}{
		{"magic", func() []byte { d := append([]byte(nil), original...); d[0] = 'X'; return d }(), "bad magic", false},
		{"header length too large", func() []byte {
			d := append([]byte(nil), original...)
			binary.BigEndian.PutUint32(d[len(FileMagic):], 0xffffffff)
			return d
		}(), "invalid backup header length", false},
		{"header length zero", func() []byte {
			d := append([]byte(nil), original...)
			binary.BigEndian.PutUint32(d[len(FileMagic):], 0)
			return d
		}(), "invalid backup header length", false},
		{"version", replaceFirst(original, `"version":1`, `"version":2`), "unsupported backup version 2", false},
		{"cipher", replaceFirst(original, `"cipher":"AES-256-GCM"`, `"cipher":"AES-256-XTS"`), "unsupported backup cipher", false},
		{"kdf name", replaceFirst(original, `"kdf":"scrypt"`, `"kdf":"scrypz"`), "unsupported backup kdf", false},
		{"kdf n bounds", replaceFirst(original, `"n":16384`, `"n":99999`), "unsupported kdf n", false},
		{"kdf r bounds", replaceFirst(original, `"r":8`, `"r":7`), "unsupported kdf r", false},
		{"kdf p bounds", replaceFirst(original, `"p":1`, `"p":0`), "unsupported kdf p", false},
		{"hostname AAD", replaceFirst(original, `"hostname":"vyos-lab"`, `"hostname":"vyos-lax"`), "", true},
		{"snapshot AAD", flipHexAfter(original, `"snapshot":"lkg-`), "", true},
		{"fingerprint AAD", flipHexAfter(original, `"sourceFingerprint":"`), "", true},
		{"createdAt AAD", replaceFirst(original, `"createdAt":"2026-12-29T12:00:00Z"`, `"createdAt":"2026-12-29T12:00:01Z"`), "", true},
		{"salt", changeBase64Char(original, `"salt":"`), "", true},
		{"nonce", changeBase64Char(original, `"nonce":"`), "", true},
		{"ciphertext first byte", flip(original, cipherStart), "", true},
		{"ciphertext middle byte", flip(original, cipherStart+(len(original)-cipherStart)/2), "", true},
		{"tag last byte", flip(original, len(original)-1), "", true},
		{"appended byte", append(append([]byte(nil), original...), 0x00), "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "tampered.vngbk")
			if err := os.WriteFile(path, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := VerifyFile(path, []byte(testPassphrase))
			if err == nil {
				t.Fatal("tampered backup was accepted")
			}
			if tc.wantDecrypt && !errors.Is(err, ErrDecrypt) {
				t.Fatalf("error = %v, want ErrDecrypt", err)
			}
			if tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want substring %q", err, tc.wantErr)
			}
			// No key material or plaintext in error output.
			if strings.Contains(err.Error(), testPassphrase) || strings.Contains(err.Error(), configCanary) {
				t.Fatal("error text leaks secret material")
			}
		})
	}
}

func TestVerifyTruncationAndMissing(t *testing.T) {
	store, _ := newTestStore(t, targetNative)
	output, _ := createTestBackup(t, store, "", testPassphrase)
	original := mustReadFile(t, output)
	headerEnd := headerEndOffset(t, original)

	cases := []struct {
		name string
		data []byte
		want string
	}{
		{"empty", []byte{}, "backup file is empty"},
		{"too short", original[:8], "too short"},
		{"cut inside header", original[:headerEnd-5], "truncated"},
		{"cut after header", original[:headerEnd], "truncated"},
		{"cut one byte (tag)", original[:len(original)-1], ""},
		{"cut ciphertext in half", original[:headerEnd+(len(original)-headerEnd)/2], ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "truncated.vngbk")
			if err := os.WriteFile(path, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := VerifyFile(path, []byte(testPassphrase))
			if err == nil {
				t.Fatal("truncated backup was accepted")
			}
			if tc.want != "" && !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}

	// Missing file, directory and oversized file.
	if _, err := VerifyFile(filepath.Join(t.TempDir(), "missing.vngbk"), []byte(testPassphrase)); err == nil || !strings.Contains(err.Error(), "open backup file") {
		t.Fatalf("missing file error = %v", err)
	}
	if _, err := VerifyFile(t.TempDir(), []byte(testPassphrase)); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("directory error = %v", err)
	}
	oversized := filepath.Join(t.TempDir(), "oversized.vngbk")
	f, err := os.Create(oversized)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(int64(MaxBackupBytes) + 1); err != nil {
		_ = f.Close()
		t.Skipf("cannot create sparse file on this platform: %v", err)
	}
	_ = f.Close()
	if _, err := VerifyFile(oversized, []byte(testPassphrase)); err == nil || !strings.Contains(err.Error(), "exceeds the safety limit") {
		t.Fatalf("oversized file error = %v", err)
	}

	// A header claiming more bytes than the file contains must be rejected
	// without reading/allocating based on the claimed length.
	crafted := append([]byte(FileMagic), 0, 0, 0x10, 0) // headerLen 4096
	crafted = append(crafted, []byte(`{"version":1}`)...)
	path := filepath.Join(t.TempDir(), "crafted.vngbk")
	if err := os.WriteFile(path, crafted, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFile(path, []byte(testPassphrase)); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("crafted header length error = %v", err)
	}
}

func TestValidateKDFBounds(t *testing.T) {
	ok := []KDFParams{
		{N: 16384, R: 8, P: 1, KeyLen: 32},
		{N: 32768, R: 8, P: 1, KeyLen: 32},
		{N: 131072, R: 8, P: 1, KeyLen: 32},
		{N: 65536, R: 8, P: 4, KeyLen: 32},
	}
	for _, params := range ok {
		if err := validateKDF(params); err != nil {
			t.Errorf("validateKDF(%+v) = %v, want nil", params, err)
		}
	}
	bad := []KDFParams{
		{N: 16384, R: 8, P: 1, KeyLen: 16},
		{N: 8192, R: 8, P: 1, KeyLen: 32},
		{N: 262144, R: 8, P: 1, KeyLen: 32},
		{N: 20000, R: 8, P: 1, KeyLen: 32},
		{N: 16384, R: 7, P: 1, KeyLen: 32},
		{N: 16384, R: 17, P: 1, KeyLen: 32},
		{N: 16384, R: 8, P: 0, KeyLen: 32},
		{N: 16384, R: 8, P: 5, KeyLen: 32},
		{N: 131072, R: 16, P: 1, KeyLen: 32}, // 256 MiB exceeds the 128 MiB limit
	}
	for _, params := range bad {
		if err := validateKDF(params); err == nil {
			t.Errorf("validateKDF(%+v) = nil, want error", params)
		}
	}
}

func TestParsePayloadRejectsMalformed(t *testing.T) {
	header := Header{Version: FormatVersion, CreatedAt: "2026-12-29T12:00:00Z", Hostname: "h", SourceFingerprint: fpOf("x")}
	valid, err := buildPayload(header, []byte("config"))
	if err != nil {
		t.Fatalf("buildPayload: %v", err)
	}
	if _, _, err := parsePayload(valid); err != nil {
		t.Fatalf("parsePayload(valid): %v", err)
	}
	// Bad magic.
	bad := append([]byte(nil), valid...)
	bad[0] = 'X'
	if _, _, err := parsePayload(bad); err == nil {
		t.Error("bad payload magic accepted")
	}
	// Oversized metadata length.
	bigMeta := append([]byte(payloadMagic), 0, 0, 0xff, 0xff)
	bigMeta = append(bigMeta, valid...)
	if _, _, err := parsePayload(bigMeta); err == nil || !strings.Contains(err.Error(), "metadata length") {
		t.Errorf("oversized payload metadata error = %v", err)
	}
	// Truncated payload / metadata.
	if _, _, err := parsePayload(valid[:10]); err == nil {
		t.Error("truncated payload accepted")
	}
	if _, _, err := parsePayload(valid[:payloadPrefixLen]); err == nil || !strings.Contains(err.Error(), "metadata is truncated") {
		t.Errorf("truncated metadata error = %v", err)
	}
	// Corrupt config checksum and size by re-encoding metadata.
	meta, _, err := parsePayload(valid)
	if err != nil {
		t.Fatal(err)
	}
	mutate := func(fn func(*payloadMeta)) []byte {
		copyMeta := meta
		fn(&copyMeta)
		metaJSON, _ := json.Marshal(copyMeta)
		out := append([]byte(payloadMagic), 0, 0, 0, 0)
		binary.BigEndian.PutUint32(out[payloadMagicLen:], uint32(len(metaJSON)))
		out = append(out, metaJSON...)
		out = append(out, []byte("config")...)
		return out
	}
	if _, _, err := parsePayload(mutate(func(m *payloadMeta) { m.ConfigSHA256 = strings.Repeat("0", 64) })); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Errorf("checksum mismatch error = %v", err)
	}
	if _, _, err := parsePayload(mutate(func(m *payloadMeta) { m.ConfigSize = 99 })); err == nil || !strings.Contains(err.Error(), "size mismatch") {
		t.Errorf("size mismatch error = %v", err)
	}
	if _, _, err := parsePayload(mutate(func(m *payloadMeta) { m.Version = 2 })); err == nil || !strings.Contains(err.Error(), "unsupported backup payload version") {
		t.Errorf("payload version error = %v", err)
	}
	// Empty config.
	empty := append([]byte(payloadMagic), 0, 0, 0, 0)
	emptyJSON, _ := json.Marshal(payloadMeta{Version: FormatVersion, ConfigSize: 0, ConfigSHA256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"})
	binary.BigEndian.PutUint32(empty[payloadMagicLen:], uint32(len(emptyJSON)))
	empty = append(empty, emptyJSON...)
	if _, _, err := parsePayload(empty); err == nil || !strings.Contains(err.Error(), "empty or exceeds") {
		t.Errorf("empty config error = %v", err)
	}
}

func TestHeaderValidation(t *testing.T) {
	valid := Header{
		Version: FormatVersion, Cipher: CipherAES256GCM, KDF: KDFScrypt, KDFParams: DefaultKDFParams(),
		Salt:      base64.RawURLEncoding.EncodeToString(make([]byte, SaltLen)),
		Nonce:     base64.RawURLEncoding.EncodeToString(make([]byte, NonceLen)),
		CreatedAt: "2026-12-29T12:00:00Z", Hostname: "vyos", Snapshot: "lkg-20261229T120000.000000000Z-abc.boot",
		SourceFingerprint: fpOf("x"),
	}
	if err := validateHeaderFields(valid); err != nil {
		t.Fatalf("valid header rejected: %v", err)
	}
	mods := []struct {
		name string
		fn   func(*Header)
	}{
		{"cipher", func(h *Header) { h.Cipher = "none" }},
		{"kdf", func(h *Header) { h.KDF = "pbkdf2" }},
		{"salt length", func(h *Header) { h.Salt = base64.RawURLEncoding.EncodeToString(make([]byte, 8)) }},
		{"salt noncanonical", func(h *Header) { h.Salt += "=" }},
		{"nonce", func(h *Header) { h.Nonce = "!!!" }},
		{"createdAt", func(h *Header) { h.CreatedAt = "yesterday" }},
		{"empty hostname", func(h *Header) { h.Hostname = "" }},
		{"control in hostname", func(h *Header) { h.Hostname = "vyos\nlab" }},
		{"snapshot traversal", func(h *Header) { h.Snapshot = "../lkg-x.boot" }},
		{"snapshot not LKG", func(h *Header) { h.Snapshot = "tx-pre-abc.boot" }},
		{"uppercase fingerprint", func(h *Header) { h.SourceFingerprint = strings.ToUpper(fpOf("x")) }},
		{"short fingerprint", func(h *Header) { h.SourceFingerprint = "abcd" }},
		{"kdf params", func(h *Header) { h.KDFParams.N = 1 }},
	}
	for _, mod := range mods {
		h := valid
		mod.fn(&h)
		if err := validateHeaderFields(h); err == nil {
			t.Errorf("%s: invalid header accepted", mod.name)
		}
	}
}

func TestSanitizeHostname(t *testing.T) {
	if got := sanitizeHostname("  vyos-lab  "); got != "vyos-lab" {
		t.Errorf("sanitizeHostname trim = %q", got)
	}
	if got := sanitizeHostname(""); got != "unknown" {
		t.Errorf("sanitizeHostname empty = %q", got)
	}
	if got := sanitizeHostname("bad\nhost\x00name"); strings.ContainsAny(got, "\n\x00") || !strings.Contains(got, "?") {
		t.Errorf("sanitizeHostname control chars = %q", got)
	}
	long := sanitizeHostname(strings.Repeat("h", 300))
	if len(long) != 255 {
		t.Errorf("sanitizeHostname length = %d, want 255", len(long))
	}
}

func TestDecryptIsIndependentOfFileModTime(t *testing.T) {
	// Plain sanity check that verification uses content, not mtime.
	store, _ := newTestStore(t, targetNative)
	output, _ := createTestBackup(t, store, "", testPassphrase)
	later := testNowTime.Add(48 * time.Hour)
	if err := os.Chtimes(output, later, later); err != nil {
		t.Skipf("cannot change mtime: %v", err)
	}
	if _, err := VerifyFile(output, []byte(testPassphrase)); err != nil {
		t.Fatalf("VerifyFile after mtime change: %v", err)
	}
}
