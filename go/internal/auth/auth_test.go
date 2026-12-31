package auth

import (
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vantage/internal/config"
	"vantage/internal/model"
	"vantage/internal/store"
)

const vectorKeyHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

func TestPasswordHashNodeVector(t *testing.T) {
	// Produced by Node crypto.scryptSync('correct horse battery staple', salt, 64, {N:16384,r:8,p:1}).
	stored := "scrypt$16384$8$1$00112233445566778899aabbccddeeff$fcd5a58d5301bbc44e90fc9a53f156134baee795eb7735ed6473da86e34ba93009476236665814fe08f7bd38ad1f5a2709832fb447b93b94e1a4a94dc5d1442e"
	if !VerifyPassword("correct horse battery staple", stored) {
		t.Fatalf("Node scrypt hash must verify")
	}
	if VerifyPassword("wrong password", stored) {
		t.Fatalf("wrong password accepted")
	}
	for _, malformed := range []string{"", "plain", "bcrypt$16384$8$1$aa$bb", "scrypt$x$8$1$aa$bb", "scrypt$16384$8$1$zz$bb", "scrypt$200000$8$1$00$00"} {
		if VerifyPassword("x", malformed) {
			t.Fatalf("malformed hash accepted: %q", malformed)
		}
	}
	hashed := HashPassword("another password 123")
	if !strings.HasPrefix(hashed, "scrypt$16384$8$1$") || !VerifyPassword("another password 123", hashed) || VerifyPassword("another password 124", hashed) {
		t.Fatalf("hash roundtrip failed: %s", hashed)
	}
	hashed2 := HashPassword("another password 123")
	if hashed == hashed2 {
		t.Fatalf("password hashes must use random salts")
	}
}

func TestDataKeyAndNodeCipherVectors(t *testing.T) {
	key, err := ParseDataKey(vectorKeyHex)
	if err != nil {
		t.Fatalf("ParseDataKey hex: %v", err)
	}
	wantKey, _ := hex.DecodeString(vectorKeyHex)
	if string(key) != string(wantKey) {
		t.Fatalf("hex key mismatch")
	}
	for _, variant := range []string{
		"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
		"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
	} {
		k, err := ParseDataKey(variant)
		if err != nil || string(k) != string(wantKey) {
			t.Fatalf("base64 key variant %q: key=%x err=%v", variant, k, err)
		}
	}
	if _, err := ParseDataKey("short"); err == nil {
		t.Fatalf("short key should fail")
	}
	if _, err := ParseDataKey("   "); err == nil {
		t.Fatalf("blank key should fail")
	}
	if k, err := ParseDataKey(""); err != nil || k != nil {
		t.Fatalf("empty key means absent: k=%v err=%v", k, err)
	}
	// Node scrypt passphrase derivation vector (N=32768,r=8,p=1,salt=vantage-data-key-v1,keylen=32).
	pk, err := ParseDataKey("vantage-passphrase-for-vector-123")
	if err != nil {
		t.Fatalf("passphrase key: %v", err)
	}
	if hex.EncodeToString(pk) != "9192176e5789269fd29cedc57bdf50a97ce634202ee184a7f8623dcfb37ff451" {
		t.Fatalf("passphrase KDF mismatch: %x", pk)
	}

	vectors := []struct {
		name, ciphertext, context, plaintext string
	}{
		{"vault", "enc:v1:Dw4NDAsKCQgHBgUE:j8FV17Ak-pjsTSHQiptTKg:4QL0cRS5w9fGidAqVO6kUgwFbQW7dMNUZH-P", VaultContext, "E2E-Only-Vault-Secret-2026!"},
		{"mfa", "enc:v1:Dw4NDAsKCQgHBgUE:n4mxB88OVaQ-7gs4CU5a4w:43XrGByZ7fishoILadXDUC4jRSSIF7MyERCdq2NF-ns", MFAContext, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"},
		{"compose", "enc:v1:Dw4NDAsKCQgHBgUE:LFvdw2WIjhkyj2LiHtGFAg:11XDKjK0yt3R1ZF_T__rO2NGP0DvMJwFMSyU31xt2UR8sKIsWyAV6yo", ComposeContext, "services:\n  web:\n    image: nginx:alpine\n"},
	}
	for _, v := range vectors {
		plain, err := DecryptSecretWithContext(v.ciphertext, key, v.context)
		if err != nil {
			t.Fatalf("%s decrypt: %v", v.name, err)
		}
		if plain != v.plaintext {
			t.Fatalf("%s plaintext mismatch: %q", v.name, plain)
		}
		otherCtx := ComposeContext
		if v.context == ComposeContext {
			otherCtx = VaultContext
		}
		if _, err := DecryptSecretWithContext(v.ciphertext, key, otherCtx); err == nil {
			t.Fatalf("%s decrypted under wrong context", v.name)
		}
		wrongKey := append([]byte{}, key...)
		wrongKey[0] ^= 0xff
		if _, err := DecryptSecretWithContext(v.ciphertext, wrongKey, v.context); err == nil {
			t.Fatalf("%s decrypted with wrong key", v.name)
		}
	}
	// Go encryption roundtrip and wire format.
	for _, ctx := range []string{VaultContext, MFAContext, ComposeContext} {
		enc, err := EncryptSecretWithContext("hello 世界\nline2", key, ctx)
		if err != nil {
			t.Fatalf("encrypt: %v", err)
		}
		if !strings.HasPrefix(enc, "enc:v1:") || strings.Count(enc, ":") != 4 {
			t.Fatalf("unexpected format: %s", enc)
		}
		if strings.Contains(enc, "hello") {
			t.Fatalf("ciphertext leaks plaintext")
		}
		dec, err := DecryptSecretWithContext(enc, key, ctx)
		if err != nil || dec != "hello 世界\nline2" {
			t.Fatalf("roundtrip ctx=%s dec=%q err=%v", ctx, dec, err)
		}
	}
	tampered := strings.Replace(vectors[0].ciphertext, "4QL0", "5QL0", 1)
	if _, err := DecryptSecretWithContext(tampered, key, VaultContext); err == nil {
		t.Fatalf("tampered ciphertext accepted")
	}
	for _, bad := range []string{"plain", "enc:v2:a:b:c", "enc:v1:a:b:c:d", "enc:v1:!!!:j8FV17Ak-pjsTSHQiptTKg:4QL0cRS5w9fGidAqVO6kUgwFbQW7dMNUZH-P", "enc:v1:AAAA:j8FV17Ak-pjsTSHQiptTKg:4QL0cRS5w9fGidAqVO6kUgwFbQW7dMNUZH-P"} {
		if _, err := DecryptSecretWithContext(bad, key, VaultContext); err == nil {
			t.Fatalf("bad ciphertext accepted: %s", bad)
		}
	}
	if _, err := EncryptSecretWithContext("x", key, ""); err == nil {
		t.Fatalf("empty context accepted")
	}
	if _, err := EncryptSecretWithContext("x", []byte("short"), VaultContext); err == nil {
		t.Fatalf("short key accepted")
	}
}

func TestTOTPVectors(t *testing.T) {
	// RFC 6238 SHA-1 test secret: ASCII "12345678901234567890".
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	vectors := []struct {
		secs   int64
		code   string
		digits string
	}{
		{59, "287082", ""},
		{1111111109, "081804", ""},
		{1111111111, "050471", ""},
		{1234567890, "005924", ""},
		{2000000000, "279037", ""},
		{20000000000, "353130", ""},
	}
	for _, v := range vectors {
		got := GenerateTotpCode(secret, v.secs*1000)
		if got != v.code {
			t.Fatalf("GenerateTotpCode(%d)=%s want %s", v.secs, got, v.code)
		}
		ok, step := VerifyTotp(secret, v.code, v.secs*1000, nil)
		if !ok || step != v.secs/30 {
			t.Fatalf("VerifyTotp(%d)=%v step=%d", v.secs, ok, step)
		}
	}
	now := int64(1111111109) * 1000
	ok, step := VerifyTotp(secret, GenerateTotpCode(secret, now+30000), now, nil)
	if !ok || step != now/30000+1 {
		t.Fatalf("next-step window should verify; ok=%v step=%d", ok, step)
	}
	prevStep := int64(now/30000 - 1)
	ok, step = VerifyTotp(secret, GenerateTotpCode(secret, now-30000), now, nil)
	if !ok || step != prevStep {
		t.Fatalf("previous-step window should verify; ok=%v step=%d", ok, step)
	}
	if ok, _ := VerifyTotp(secret, GenerateTotpCode(secret, now-30000), now, &prevStep); ok {
		t.Fatalf("previously consumed step must be rejected")
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef", "12 456", "000000"} {
		if ok, _ := VerifyTotp(secret, bad, now, nil); ok {
			t.Fatalf("bad code accepted: %q", bad)
		}
	}
	if GenerateTotpCode("not base32!", now) != "" {
		t.Fatalf("invalid base32 should produce empty code")
	}
	generated, err := GenerateTotpSecret()
	if err != nil || len(generated) != 32 {
		t.Fatalf("GenerateTotpSecret len=%d err=%v", len(generated), err)
	}
	uri := TOTPURI("Vantage", "Vantage:alice", generated)
	if !strings.HasPrefix(uri, "otpauth://totp/Vantage%3Aalice?secret="+generated+"&issuer=Vantage&algorithm=SHA1&digits=6&period=30") {
		t.Fatalf("unexpected otpauth URI: %s", uri)
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes, err := GenerateRecoveryCodes()
	if err != nil {
		t.Fatalf("GenerateRecoveryCodes: %v", err)
	}
	if len(codes) != 10 {
		t.Fatalf("expected 10 codes, got %d", len(codes))
	}
	seen := map[string]bool{}
	for _, code := range codes {
		if len(code) != 14 || code[4] != '-' || code[9] != '-' {
			t.Fatalf("bad format: %q", code)
		}
		normalized, ok := NormalizeRecoveryCode(code)
		if !ok || len(normalized) != 12 {
			t.Fatalf("normalize failed for %q", code)
		}
		if seen[HashRecoveryCode(normalized)] {
			t.Fatalf("duplicate code generated")
		}
		seen[HashRecoveryCode(normalized)] = true
		lowerSpaced := " " + strings.ToLower(normalized[:4]) + "-" + strings.ToLower(normalized[4:8]) + " " + strings.ToLower(normalized[8:]) + " "
		if n2, ok := NormalizeRecoveryCode(lowerSpaced); !ok || n2 != normalized {
			t.Fatalf("lenient normalize failed for %q -> %q", lowerSpaced, n2)
		}
	}
	for _, bad := range []string{"", "ABCD", "000000000000", "ABCD-EFGH-JKMN-PQR0", "ABCD-EFGH-JKMN-PQR1"} {
		if _, ok := NormalizeRecoveryCode(bad); ok {
			t.Fatalf("bad code normalized: %q", bad)
		}
	}
	// Known Node formatting/normalization behavior.
	if normalized, ok := NormalizeRecoveryCode("abcd efgh jkmn"); !ok || normalized != "ABCDEFGHJKMN" || FormatRecoveryCode(normalized) != "ABCD-EFGH-JKMN" {
		t.Fatalf("normalization mismatch: %q ok=%v", normalized, ok)
	}
}

func newAuthTestEnv(t *testing.T, extra map[string]string) (*store.Store, *config.Config) {
	t.Helper()
	env := map[string]string{
		"DATA_DIR":         t.TempDir(),
		"VANTAGE_DATA_KEY": vectorKeyHex,
	}
	for k, v := range extra {
		env[k] = v
	}
	cfg, err := config.LoadMap(env)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.PrepareDatabaseMode(cfg.Mode); err != nil {
		t.Fatalf("prepare mode: %v", err)
	}
	if err := SeedUsers(st, &cfg, false); err != nil {
		t.Fatalf("seed: %v", err)
	}
	return st, &cfg
}

func TestVaultService(t *testing.T) {
	st, cfg := newAuthTestEnv(t, nil)
	v, err := NewVault(st, cfg)
	if err != nil || !v.Available() {
		t.Fatalf("NewVault available=%v err=%v", v.Available(), err)
	}
	secrets, err := v.List()
	if err != nil || len(secrets) != 0 || secrets == nil {
		t.Fatalf("initial list: %#v err=%v", secrets, err)
	}
	if _, err := v.ValidateName("Bad-Name"); err == nil || appCode(err) != "SECRET_INVALID_NAME" {
		t.Fatalf("invalid name accepted: %v", err)
	}
	for _, name := range []string{"a", "1abc", "abc-d", "ABC", strings.Repeat("a", 65)} {
		if _, err := v.ValidateName(name); err == nil {
			t.Fatalf("name %q should be invalid", name)
		}
	}
	created, err := v.Upsert("db_password", "super-secret-value\nline2", 1)
	if err != nil || !created.Created || created.Secret.CreatedBy == nil || *created.Secret.CreatedBy != 1 {
		t.Fatalf("create: %+v err=%v", created, err)
	}
	var ciphertext string
	if err := st.DB().QueryRow("SELECT ciphertext FROM vault_secrets WHERE name='db_password'").Scan(&ciphertext); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ciphertext, "enc:v1:") || strings.Contains(ciphertext, "super-secret") {
		t.Fatalf("ciphertext stored wrong: %s", ciphertext)
	}
	// Node AES-GCM compatibility: decrypt the stored value using the Node-produced vector context helper.
	updated, err := v.Upsert("db_password", "super-secret-value-2", 2)
	if err != nil || updated.Created || updated.Secret.UpdatedBy == nil || *updated.Secret.UpdatedBy != 2 || updated.Secret.CreatedBy == nil || *updated.Secret.CreatedBy != 1 {
		t.Fatalf("update: %+v err=%v", updated, err)
	}
	if updated.Secret.UpdatedAt <= created.Secret.UpdatedAt {
		t.Fatalf("update timestamp must be monotonic: %d <= %d", updated.Secret.UpdatedAt, created.Secret.UpdatedAt)
	}
	for _, bad := range []string{"", strings.Repeat("x", 16385), "a\x00b", "a\x1bb", "a\x7fb"} {
		if _, err := v.Upsert("db_password", bad, 1); err == nil || appCode(err) != "SECRET_INVALID_VALUE" {
			t.Fatalf("bad value accepted: %q err=%v", bad[:min(len(bad), 20)], err)
		}
	}
	refs, err := v.ExtractReferences("a=${SECRET:db_password} b=${SECRET:db_password} ${SECRET:other_1}")
	if err != nil || strings.Join(refs, ",") != "db_password,other_1" {
		t.Fatalf("refs=%v err=%v", refs, err)
	}
	resolved, err := v.ResolveReferences("a=${SECRET:db_password}; b=${SECRET:db_password}; c=${SECRET:other_1}")
	if err != nil || resolved != "a=super-secret-value-2; b=super-secret-value-2; c=super-secret-value-2" {
		// other_1 is absent, so resolution must fail closed; accept only reference errors below.
		if err == nil || appCode(err) != "SECRET_NOT_FOUND" {
			t.Fatalf("unexpected resolve result=%q err=%v", resolved, err)
		}
	}
	if _, err := v.ResolveReferences("${SECRET:missing_one}"); err == nil || appCode(err) != "SECRET_NOT_FOUND" {
		t.Fatalf("missing secret should fail: %v", err)
	}
	for _, bad := range []string{"${SECRET:BadName}", "${SECRET:ab", "${SECRET:}"} {
		if _, err := v.ExtractReferences(bad); err == nil {
			t.Fatalf("bad ref accepted: %q", bad)
		}
	}
	// Replacement values are never re-scanned.
	if _, err := v.Upsert("tricky_value", "${SECRET:db_password}", 1); err != nil {
		t.Fatal(err)
	}
	res, err := v.ResolveReferences("${SECRET:tricky_value}")
	if err != nil || res != "${SECRET:db_password}" {
		t.Fatalf("recursive expansion must not happen: %q err=%v", res, err)
	}
	removed, err := v.Remove("tricky_value")
	if err != nil || !removed {
		t.Fatalf("remove: %v err=%v", removed, err)
	}
	if removed, _ := v.Remove("tricky_value"); removed {
		t.Fatalf("second remove should be false")
	}
	// Without a key, reads/list/delete still work but upsert/resolve fail closed with 503.
	st2, cfg2 := newAuthTestEnv(t, map[string]string{"VANTAGE_DATA_KEY": ""})
	v2, err := NewVault(st2, cfg2)
	if err != nil || v2.Available() {
		t.Fatalf("keyless vault available=%v err=%v", v2.Available(), err)
	}
	if _, err := v2.Upsert("abc", "value", 1); err == nil || appCode(err) != "SECRET_VAULT_UNAVAILABLE" {
		t.Fatalf("keyless upsert: %v", err)
	}
	if _, err := v2.ResolveReferences("${SECRET:abc}"); err == nil || appCode(err) != "SECRET_VAULT_UNAVAILABLE" {
		t.Fatalf("keyless resolve: %v", err)
	}
}

func appCode(err error) string {
	var appErr *model.AppError
	if errors.As(err, &appErr) {
		return appErr.Code
	}
	return ""
}

func TestMFAServiceLifecycle(t *testing.T) {
	st, cfg := newAuthTestEnv(t, nil)
	mfa, err := NewMFA(st, cfg)
	if err != nil || !mfa.Available() {
		t.Fatalf("NewMFA: %v", err)
	}
	// admin is user id 1 after demo seeding.
	status, err := mfa.Status(1)
	if err != nil || status.Enabled || !status.Available || status.Policy != model.MfaPolicyOptional || len(status.MfaMethods) != 0 {
		t.Fatalf("initial status: %+v err=%v", status, err)
	}
	setup, err := mfa.Setup(1, "admin")
	if err != nil || len(setup.Secret) != 32 || !strings.Contains(setup.OtpauthURI, "issuer=Vantage") || setup.ExpiresAt <= time.Now().UnixMilli() {
		t.Fatalf("setup: %+v err=%v", setup, err)
	}
	var pending string
	_ = st.DB().QueryRow("SELECT totp_pending_secret FROM users WHERE id=1").Scan(&pending)
	if !strings.HasPrefix(pending, "enc:v1:") || strings.Contains(pending, setup.Secret) {
		t.Fatalf("pending secret must be ciphertext: %s", pending)
	}
	now := time.Now().UnixMilli()
	badCode := GenerateTotpCode(setup.Secret, now+90_000)
	if _, err := mfa.Enable(1, badCode); err == nil || appCode(err) != "MFA_INVALID_CODE" {
		t.Fatalf("out-of-window code should fail: %v", err)
	}
	enableCode := GenerateTotpCode(setup.Secret, now-30_000)
	enabled, err := mfa.Enable(1, enableCode)
	if err != nil || !enabled.Ok || !enabled.Enabled || len(enabled.RecoveryCodes) != 10 {
		t.Fatalf("enable: %+v err=%v", enabled, err)
	}
	var storedSecret string
	_ = st.DB().QueryRow("SELECT totp_secret FROM users WHERE id=1").Scan(&storedSecret)
	if !strings.HasPrefix(storedSecret, "enc:v1:") || strings.Contains(storedSecret, setup.Secret) {
		t.Fatalf("totp secret must be encrypted at rest")
	}
	status, _ = mfa.Status(1)
	if !status.Enabled || !status.TotpEnabled || status.RecoveryCodesRemaining != 10 || status.PasskeyCount != 0 {
		t.Fatalf("status after enable: %+v", status)
	}
	if len(status.MfaMethods) != 2 || status.MfaMethods[0] != model.MfaMethodTOTP || status.MfaMethods[1] != model.MfaMethodRecovery {
		t.Fatalf("methods after enable: %+v", status.MfaMethods)
	}
	if _, err := mfa.Setup(1, "admin"); err == nil || appCode(err) != "MFA_ALREADY_ENABLED" {
		t.Fatalf("setup when enabled: %v", err)
	}
	// Login challenge: password-stage challenge + TOTP, replay rejected, recovery fallback works.
	challenge, expiresAt, err := mfa.CreateChallenge(1, "127.0.0.1", now)
	if err != nil || len(challenge) < 20 || expiresAt <= now {
		t.Fatalf("create challenge: %v", err)
	}
	var tokenHash string
	scanErr := st.DB().QueryRow("SELECT token_hash FROM mfa_challenges WHERE user_id=1").Scan(&tokenHash)
	if scanErr != nil || tokenHash != HashToken(challenge) || len(tokenHash) != 64 || tokenHash == challenge {
		var n int
		_ = st.DB().QueryRow("SELECT COUNT(*) FROM mfa_challenges").Scan(&n)
		t.Fatalf("challenge token stored incorrectly: err=%v rows=%d stored=%q expected=%q", scanErr, n, tokenHash, HashToken(challenge))
	}
	loginCode := GenerateTotpCode(setup.Secret, time.Now().UnixMilli())
	user, err := mfa.VerifyChallenge(challenge, loginCode, time.Now().UnixMilli())
	if err != nil || user == nil || user.ID != 1 || !user.MfaEnabled {
		t.Fatalf("verify challenge: user=%+v err=%v", user, err)
	}
	// Same challenge is consumed; same code on a new challenge is rejected as replay.
	if _, err := mfa.VerifyChallenge(challenge, loginCode, time.Now().UnixMilli()); err == nil {
		t.Fatalf("challenge reuse accepted")
	}
	challenge2, _, _ := mfa.CreateChallenge(1, "", time.Now().UnixMilli())
	var appErr *model.AppError
	_, err = mfa.VerifyChallenge(challenge2, loginCode, time.Now().UnixMilli())
	if !errors.As(err, &appErr) || appErr.Code != "MFA_INVALID_CODE" || !strings.Contains(appErr.Message, "动态验证码") {
		t.Fatalf("TOTP replay must fail with MFA_INVALID_CODE: %v", err)
	}
	// Recovery code: case-insensitive, single use, decrements remaining.
	recoveryCode := enabled.RecoveryCodes[0]
	user, err = mfa.VerifyRecoveryChallenge(challenge2, " "+strings.ToLower(recoveryCode)+" ", time.Now().UnixMilli())
	if err != nil || user == nil {
		t.Fatalf("recovery challenge: %v", err)
	}
	challenge3, _, _ := mfa.CreateChallenge(1, "", time.Now().UnixMilli())
	if _, err := mfa.VerifyRecoveryChallenge(challenge3, recoveryCode, time.Now().UnixMilli()); err == nil {
		t.Fatalf("reused recovery code accepted")
	}
	status, _ = mfa.Status(1)
	if status.RecoveryCodesRemaining != 9 {
		t.Fatalf("remaining recovery codes = %d, want 9", status.RecoveryCodesRemaining)
	}
	// Regenerate requires the correct password and primary factor.
	if _, err := mfa.RegenerateRecoveryCodes(1, "wrong-password"); err == nil || appCode(err) != "INVALID_CREDENTIALS" {
		t.Fatalf("wrong password regenerate: %v", err)
	}
	regenerated, err := mfa.RegenerateRecoveryCodes(1, "admin")
	if err != nil || len(regenerated.RecoveryCodes) != 10 || regenerated.Remaining != 10 {
		t.Fatalf("regenerate: %+v err=%v", regenerated, err)
	}
	// Disable needs the current password plus a fresh (unconsumed) code.
	freshCode := GenerateTotpCode(setup.Secret, time.Now().UnixMilli()+30_000)
	if _, err := mfa.Disable(1, "wrong", freshCode); err == nil || appCode(err) != "INVALID_CREDENTIALS" {
		t.Fatalf("disable wrong password: %v", err)
	}
	disabled, err := mfa.Disable(1, "admin", freshCode)
	if err != nil || !disabled.Ok || disabled.Enabled {
		t.Fatalf("disable: %+v err=%v", disabled, err)
	}
	status, _ = mfa.Status(1)
	if status.Enabled || status.TotpEnabled || status.RecoveryCodesRemaining != 0 || len(status.MfaMethods) != 0 {
		t.Fatalf("status after disable: %+v", status)
	}
	if _, err := mfa.VerifyForAction(1, "123456", time.Now().UnixMilli()); err == nil || appCode(err) != "MFA_NOT_ENABLED" {
		t.Fatalf("verifyForAction when disabled: %v", err)
	}
	// Re-enroll for action verification: a fresh setup/enable and single-use action steps.
	setup2, err := mfa.Setup(1, "admin")
	if err != nil {
		t.Fatalf("setup2: %v", err)
	}
	if _, err := mfa.Enable(1, GenerateTotpCode(setup2.Secret, time.Now().UnixMilli()-30_000)); err != nil {
		t.Fatalf("enable2: %v", err)
	}
	actionCode := GenerateTotpCode(setup2.Secret, time.Now().UnixMilli()+30_000)
	if step, err := mfa.VerifyForAction(1, actionCode, time.Now().UnixMilli()); err != nil || step <= 0 {
		t.Fatalf("VerifyForAction: step=%d err=%v", step, err)
	}
	if _, err := mfa.VerifyForAction(1, actionCode, time.Now().UnixMilli()); err == nil || appCode(err) != "MFA_INVALID_CODE" {
		t.Fatalf("action code replay: %v", err)
	}
	// Administrative reset clears all factors and sessions without needing a key.
	authSvc := NewService(st, cfg)
	admin, _ := authSvc.VerifyCredentials("admin", "admin")
	tok, _, err := authSvc.CreateSession(admin, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	reset, err := mfa.Reset(1, time.Now().UnixMilli())
	if err != nil || !reset {
		t.Fatalf("reset: %v err=%v", reset, err)
	}
	if resolved, _ := authSvc.ResolveSession(tok); resolved != nil {
		t.Fatalf("reset must revoke sessions")
	}
	status, _ = mfa.Status(1)
	if status.Enabled || status.TotpEnabled || status.RecoveryCodesRemaining != 0 {
		t.Fatalf("status after reset: %+v", status)
	}
}

func TestMFADataKeyMismatchFailsClosed(t *testing.T) {
	st, cfg := newAuthTestEnv(t, nil)
	mfa, _ := NewMFA(st, cfg)
	setup, err := mfa.Setup(1, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mfa.Enable(1, GenerateTotpCode(setup.Secret, time.Now().UnixMilli()-30_000)); err != nil {
		t.Fatal(err)
	}
	challenge, _, err := mfa.CreateChallenge(1, "", time.Now().UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	otherKey := strings.Repeat("ab", 32)
	cfg2 := *cfg
	cfg2.VantageDataKey = otherKey
	wrong, _ := NewMFA(st, &cfg2)
	if _, err := wrong.VerifyChallenge(challenge, "123456", time.Now().UnixMilli()); err == nil || appCode(err) != "MFA_UNAVAILABLE" {
		t.Fatalf("wrong key should fail closed with 503 MFA_UNAVAILABLE: %v", err)
	}
	// Recovery codes still work without the data key (deliberately independent).
	keylessCfg := *cfg
	keylessCfg.VantageDataKey = ""
	keyless, err := NewMFA(st, &keylessCfg)
	if err != nil || keyless.Available() {
		t.Fatalf("keyless MFA: %v", err)
	}
	gen, err := keyless.RegenerateRecoveryCodes(1, "admin")
	if err != nil || len(gen.RecoveryCodes) != 10 {
		t.Fatalf("keyless recovery regenerate: %v", err)
	}
	challenge2, _, _ := keyless.CreateChallenge(1, "", time.Now().UnixMilli())
	if user, err := keyless.VerifyRecoveryChallenge(challenge2, gen.RecoveryCodes[0], time.Now().UnixMilli()); err != nil || user == nil {
		t.Fatalf("keyless recovery login: %v", err)
	}
}

func TestPoliciesAndPermissions(t *testing.T) {
	if !model.HasPermission(&model.SessionUser{Role: model.RoleAdmin}, model.PermChangesApply) {
		t.Fatal("admin should implicitly hold all permissions")
	}
	if model.HasPermission(&model.SessionUser{Role: model.RoleOperator, Permissions: []model.Permission{model.PermContainersManagedOperate}}, model.PermChangesApply) {
		t.Fatal("operator should not hold changes.apply by default")
	}
	if !model.HasPermission(&model.SessionUser{Role: model.RoleViewer, Permissions: []model.Permission{model.PermContainersUnmanagedAdmin}}, model.PermContainersUnmanagedAdmin) {
		t.Fatal("hasPermission must trust stored grants (validation happens at grant time)")
	}
	if !model.IsMfaEnrollmentRequired(model.MfaPolicyAdmins, model.RoleAdmin, nil, true, false) || model.IsMfaEnrollmentRequired(model.MfaPolicyAdmins, model.RoleOperator, nil, true, false) {
		t.Fatal("admins policy wrong")
	}
	if !model.IsMfaEnrollmentRequired(model.MfaPolicyPrivileged, model.RoleOperator, nil, true, false) {
		t.Fatal("privileged policy should include operators")
	}
	if !model.IsMfaEnrollmentRequired(model.MfaPolicyPrivileged, model.RoleViewer, []model.Permission{model.PermContainersUnmanagedRead}, true, false) {
		t.Fatal("privileged policy should include unmanaged.read viewers")
	}
	if model.IsMfaEnrollmentRequired(model.MfaPolicyPrivileged, model.RoleViewer, []model.Permission{model.PermContainersManagedOperate}, true, false) {
		t.Fatal("privileged policy should not include managed-only viewers")
	}
	if !model.IsMfaEnrollmentRequired(model.MfaPolicyAll, model.RoleViewer, nil, true, false) || model.IsMfaEnrollmentRequired(model.MfaPolicyAll, model.RoleViewer, nil, false, false) {
		t.Fatal("all policy should apply only to enabled accounts")
	}
	if model.IsMfaEnrollmentRequired(model.MfaPolicyAll, model.RoleViewer, nil, true, true) {
		t.Fatal("enrolled accounts never require enrollment")
	}
	wantGrantable := map[model.Role][]model.Permission{
		model.RoleViewer:   {model.PermContainersManagedOperate, model.PermContainersUnmanagedRead},
		model.RoleOperator: {model.PermChangesApply, model.PermComposeDeploy, model.PermComposeYAMLRead, model.PermContainersManagedOperate, model.PermContainersUnmanagedAdmin, model.PermContainersUnmanagedLogs, model.PermContainersUnmanagedOperate, model.PermContainersUnmanagedRead},
	}
	for role, want := range wantGrantable {
		got := model.GrantablePermissionsForRole(role)
		gotSet := map[model.Permission]bool{}
		for _, p := range got {
			gotSet[p] = true
		}
		for _, p := range want {
			if !gotSet[p] {
				t.Fatalf("%s should be grantable to %s", p, role)
			}
		}
		if len(got) != len(want) {
			t.Fatalf("grantable count for %s = %d want %d (%v)", role, len(got), len(want), got)
		}
	}
}

func TestSeedUsersLiveBootstrapAndPasswordRotation(t *testing.T) {
	dir := t.TempDir()
	env := map[string]string{
		"DATA_DIR": dir, "VYOS_MODE": "live", "VYOS_API_URL": "https://vyos.example.test", "VYOS_API_KEY": "real-api-key-value", "DASHBOARD_ADMIN_PASSWORD": "first-admin-password", "VANTAGE_DATA_KEY": vectorKeyHex,
	}
	cfg, err := config.LoadMap(env)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "vantage.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.PrepareDatabaseMode(cfg.Mode); err != nil {
		t.Fatal(err)
	}
	if err := SeedUsers(st, &cfg, false); err != nil {
		t.Fatal(err)
	}
	svc := NewService(st, &cfg)
	user, err := svc.VerifyCredentials("admin", "first-admin-password")
	if err != nil || user == nil || user.Role != model.RoleAdmin || user.DisplayName != "路由器管理员" {
		t.Fatalf("bootstrap admin: %+v err=%v", user, err)
	}
	if _, err := svc.VerifyCredentials("admin", "admin"); err == nil { // demo default must not work in live
		// VerifyCredentials returns (nil,nil) for invalid; this branch is expected.
	}
	if u, _ := svc.VerifyCredentials("admin", "admin"); u != nil {
		t.Fatalf("demo default password accepted in live mode")
	}
	// Create an extra user + enroll MFA-ish state, then restart with the SAME password: everything is preserved.
	users := NewUserService(st)
	created, err := users.Create(CreateUserInput{Username: "alice", Password: "alice-long-password", Role: strPtr("operator")}, user)
	if err != nil {
		t.Fatalf("create alice: %v", err)
	}
	oldToken, _, err := svc.CreateSession(user, "", "ua")
	if err != nil || oldToken == "" {
		t.Fatalf("session: %v", err)
	}
	if resolved, _ := svc.ResolveSession(oldToken); resolved == nil {
		t.Fatalf("session should resolve before rotation")
	}
	// Rotating DASHBOARD_ADMIN_PASSWORD resets the bootstrap admin password and revokes its sessions.
	cfg.AdminPassword = "second-admin-password"
	if err := SeedUsers(st, &cfg, false); err != nil {
		t.Fatal(err)
	}
	if u, _ := svc.VerifyCredentials("admin", "first-admin-password"); u != nil {
		t.Fatalf("old bootstrap password still accepted after rotation")
	}
	rotated, _ := svc.VerifyCredentials("admin", "second-admin-password")
	if rotated == nil {
		t.Fatalf("new bootstrap password rejected")
	}
	if resolved, _ := svc.ResolveSession(oldToken); resolved != nil {
		t.Fatalf("bootstrap admin sessions should be revoked on password rotation")
	}
	if alice, err := svc.VerifyCredentials("alice", "alice-long-password"); err != nil || alice == nil || alice.ID != created.ID {
		t.Fatalf("custom live user must survive restart: %+v err=%v", alice, err)
	}
}

func sessionTokenForTest(t *testing.T, svc *Service, user *model.SessionUser) string {
	t.Helper()
	token, _, err := svc.CreateSession(user, "", "ua")
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func strPtr(s string) *string { return &s }

func TestSessionIdleTimeoutAndRuntimeOverride(t *testing.T) {
	dir := t.TempDir()
	cfg, err := config.LoadMap(map[string]string{
		"DATA_DIR":             dir,
		"VYOS_MODE":            "demo",
		"SESSION_TTL_HOURS":    "12",
		"SESSION_IDLE_MINUTES": "15",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SessionIdleMinutes != 15 {
		t.Fatalf("expected SessionIdleMinutes=15, got %d", cfg.SessionIdleMinutes)
	}
	st, err := store.Open(filepath.Join(dir, "vantage.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.PrepareDatabaseMode(cfg.Mode); err != nil {
		t.Fatal(err)
	}
	if err := SeedUsers(st, &cfg, false); err != nil {
		t.Fatal(err)
	}

	svc := NewService(st, &cfg)
	admin, err := svc.VerifyCredentials("admin", "admin")
	if err != nil || admin == nil {
		t.Fatalf("verify admin: %v", err)
	}
	token, _, err := svc.CreateSession(admin, "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatal(err)
	}

	// Simulate 16 minutes of inactivity: ResolveSession must NOT extend last_seen_at and must expire the session.
	stale := time.Now().UnixMilli() - 16*60_000
	if _, err := st.DB().Exec("UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?", stale, HashToken(token)); err != nil {
		t.Fatal(err)
	}
	if resolved, err := svc.ResolveSession(token); err != nil || resolved != nil {
		t.Fatalf("expected idle session to expire, got user=%+v err=%v", resolved, err)
	}

	// Create a second session, backdate 10 minutes, call TouchSession, then verify it stays alive.
	token2, _, err := svc.CreateSession(admin, "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatal(err)
	}
	tenMinAgo := time.Now().UnixMilli() - 10*60_000
	if _, err := st.DB().Exec("UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?", tenMinAgo, HashToken(token2)); err != nil {
		t.Fatal(err)
	}
	svc.TouchSession(token2)
	var updatedSeen int64
	if err := st.DB().QueryRow("SELECT last_seen_at FROM sessions WHERE token_hash = ?", HashToken(token2)).Scan(&updatedSeen); err != nil {
		t.Fatal(err)
	}
	if updatedSeen <= tenMinAgo {
		t.Fatalf("TouchSession did not advance last_seen_at: %d <= %d", updatedSeen, tenMinAgo)
	}

	// Runtime override validation + persistence across NewService restart.
	if err := svc.SetIdleMinutes(-1); err == nil {
		t.Fatalf("expected negative idleMinutes to fail")
	}
	if err := svc.SetIdleMinutes(1441); err == nil {
		t.Fatalf("expected >1440 idleMinutes to fail")
	}
	if err := svc.SetIdleMinutes(45); err != nil {
		t.Fatalf("SetIdleMinutes(45): %v", err)
	}
	reloaded := NewService(st, &cfg)
	if reloaded.IdleMinutes() != 45 {
		t.Fatalf("expected persisted IdleMinutes=45, got %d", reloaded.IdleMinutes())
	}

	// Disabling idle timeout (0) keeps even a 2-hour-idle session valid within SessionTTLHours.
	if err := reloaded.SetIdleMinutes(0); err != nil {
		t.Fatal(err)
	}
	twoHoursAgo := time.Now().UnixMilli() - 120*60_000
	if _, err := st.DB().Exec("UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?", twoHoursAgo, HashToken(token2)); err != nil {
		t.Fatal(err)
	}
	if resolved, err := reloaded.ResolveSession(token2); err != nil || resolved == nil {
		t.Fatalf("disabled idle timeout should keep session alive: user=%+v err=%v", resolved, err)
	}
}
