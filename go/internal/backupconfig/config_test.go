package backupconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"vantage/internal/auth"
	"vantage/internal/store"
)

func testKey(seed byte) []byte {
	return bytes.Repeat([]byte{seed}, 32)
}

func newTestService(t *testing.T, key []byte) (*Service, *store.Store) {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	svc, err := New(st.DB(), key)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return svc, st
}

func TestConfigEncryptedCRUDAndRedaction(t *testing.T) {
	svc, st := newTestService(t, testKey(0x11))
	const (
		host   = "https://dav.example.com"
		path   = "/private-dav-path/files/owner/"
		user   = "webdav-user-canary"
		pass   = "webdav-pass-canary"
		secret = "canary"
	)

	initial, err := svc.Get()
	if err != nil {
		t.Fatalf("initial Get: %v", err)
	}
	if initial.Configured || initial.Enabled || initial.Target != "" || !initial.Available || !initial.EncryptionAvailable {
		t.Fatalf("initial view: %+v", initial)
	}

	saved, err := svc.Save(Input{Enabled: true, URL: host + path, Username: user, Password: pass})
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	if !saved.Configured || !saved.Enabled || saved.Target != host || !saved.UsernameConfigured || !saved.PasswordConfigured ||
		!saved.Available || !saved.EncryptionAvailable {
		t.Fatalf("saved view: %+v", saved)
	}
	rawView, _ := json.Marshal(saved)
	for _, forbidden := range []string{secret, "private-dav-path", path, user, pass} {
		if strings.Contains(string(rawView), forbidden) {
			t.Fatalf("view leaked %q: %s", forbidden, rawView)
		}
	}

	// All three sensitive fields are encrypted with domain-separated AAD and
	// neither plaintext nor raw ciphertext can be read as the submitted values.
	var enabled int
	var urlEnc, userEnc, passEnc string
	if err := st.DB().QueryRow(`SELECT enabled, url_enc, username_enc, password_enc FROM backup_webdav_config WHERE id = 1`).
		Scan(&enabled, &urlEnc, &userEnc, &passEnc); err != nil {
		t.Fatalf("read raw row: %v", err)
	}
	if enabled != 1 {
		t.Fatalf("raw enabled = %d, want 1", enabled)
	}
	for name, encrypted := range map[string]string{"url": urlEnc, "username": userEnc, "password": passEnc} {
		if !auth.IsEncryptedSecret(encrypted) || !strings.HasPrefix(encrypted, auth.EncryptedSecretPrefix) {
			t.Fatalf("%s is not encrypted: %q", name, encrypted)
		}
	}
	rowText := urlEnc + " " + userEnc + " " + passEnc
	for _, forbidden := range []string{secret, "private-dav-path", "dav.example.com", user, pass} {
		if strings.Contains(rowText, forbidden) {
			t.Fatalf("raw row leaked %q", forbidden)
		}
	}
	if _, err := auth.DecryptSecretWithContext(urlEnc, testKey(0x11), WebDAVUsernameContext); err == nil {
		t.Fatal("URL ciphertext must not decrypt under the username AAD")
	}
	if got, err := auth.DecryptSecretWithContext(passEnc, testKey(0x11), WebDAVPasswordContext); err != nil || got != pass {
		t.Fatalf("password decrypt = %q err=%v", got, err)
	}

	view, err := svc.Get()
	if err != nil || view != saved {
		t.Fatalf("Get after Save = %+v err=%v, want %+v", view, err, saved)
	}
	target, configured, err := svc.Target()
	if err != nil || !configured || target == nil {
		t.Fatalf("Target = %v configured=%v err=%v", target, configured, err)
	}
	if target.Target() != host || target.DirectoryURL() != host+path || target.Username() != user {
		t.Fatalf("resolved target target=%q dir=%q user=%q", target.Target(), target.DirectoryURL(), target.Username())
	}

	// Blank URL/username/password keep the existing stored values; disabled
	// config resolves to no per-run target so env fallback remains possible.
	disabled, err := svc.Save(Input{Enabled: false})
	if err != nil {
		t.Fatalf("disable Save: %v", err)
	}
	if !disabled.Configured || disabled.Enabled || disabled.Target != host || !disabled.UsernameConfigured || !disabled.PasswordConfigured {
		t.Fatalf("disabled view: %+v", disabled)
	}
	target, configured, err = svc.Target()
	if err != nil || !configured || target != nil {
		t.Fatalf("disabled Target = %v configured=%v err=%v", target, configured, err)
	}

	reenabled, err := svc.Save(Input{Enabled: true, URL: "", Username: "", Password: ""})
	if err != nil || !reenabled.Enabled || reenabled.Target != host || !reenabled.UsernameConfigured || !reenabled.PasswordConfigured {
		t.Fatalf("re-enable keeping fields: %+v err=%v", reenabled, err)
	}
	target, _, err = svc.Target()
	if err != nil || target == nil || target.DirectoryURL() != host+path || target.Username() != user {
		t.Fatalf("re-enabled Target = %v err=%v", target, err)
	}

	// Updating only the password keeps URL and username.
	if updated, err := svc.Save(Input{Enabled: true, Password: "new-pass-canary"}); err != nil || updated.Target != host || !updated.UsernameConfigured || !updated.PasswordConfigured {
		t.Fatalf("password update: %+v err=%v", updated, err)
	}
	var nextPassEnc string
	if err := st.DB().QueryRow(`SELECT password_enc FROM backup_webdav_config WHERE id = 1`).Scan(&nextPassEnc); err != nil {
		t.Fatal(err)
	}
	if nextPassEnc == passEnc {
		t.Fatal("password ciphertext did not change")
	}
	if got, err := auth.DecryptSecretWithContext(nextPassEnc, testKey(0x11), WebDAVPasswordContext); err != nil || got != "new-pass-canary" {
		t.Fatalf("new password decrypt = %q err=%v", got, err)
	}

	// Explicit clear keeps the username but removes Basic Auth password.
	clearedPass, err := svc.Save(Input{Enabled: true, ClearPassword: true})
	if err != nil || !clearedPass.UsernameConfigured || clearedPass.PasswordConfigured {
		t.Fatalf("clear password: %+v err=%v", clearedPass, err)
	}
	clearedAll, err := svc.Save(Input{Enabled: true, ClearUsername: true, ClearPassword: true})
	if err != nil || clearedAll.UsernameConfigured || clearedAll.PasswordConfigured || clearedAll.Target != host {
		t.Fatalf("clear credentials: %+v err=%v", clearedAll, err)
	}
	anonTarget, _, err := svc.Target()
	if err != nil || anonTarget == nil || anonTarget.Username() != "" {
		t.Fatalf("anonymous target = %v err=%v", anonTarget, err)
	}

	if err := svc.Delete(); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	deleted, err := svc.Get()
	if err != nil || deleted.Configured || deleted.Enabled || deleted.Target != "" || !deleted.Available || !deleted.EncryptionAvailable {
		t.Fatalf("deleted view: %+v err=%v", deleted, err)
	}
	if target, configured, err := svc.Target(); err != nil || configured || target != nil {
		t.Fatalf("deleted Target = %v configured=%v err=%v", target, configured, err)
	}
}

func TestConfigRequiresDataKeyAndHandlesKeyChanges(t *testing.T) {
	svc, st := newTestService(t, testKey(0x22))
	if _, err := svc.Save(Input{Enabled: true, URL: "https://dav.example.com/dav", Username: "alice", Password: "secret-pass"}); err != nil {
		t.Fatalf("Save: %v", err)
	}

	noKey, err := New(st.DB(), nil)
	if err != nil {
		t.Fatalf("New without key: %v", err)
	}
	view, err := noKey.Get()
	if err != nil {
		t.Fatalf("Get without key: %v", err)
	}
	if !view.Configured || !view.Enabled || view.Available || view.EncryptionAvailable || view.Target != "" || view.UsernameConfigured || view.PasswordConfigured {
		t.Fatalf("view without key: %+v", view)
	}
	if _, err := noKey.Save(Input{Enabled: true, URL: "https://other.example.com/dav", Username: "u", Password: "p"}); !errors.Is(err, ErrEncryptionUnavailable) {
		t.Fatalf("Save without key = %v, want ErrEncryptionUnavailable", err)
	}
	if target, configured, err := noKey.Target(); target != nil || !configured || !errors.Is(err, ErrEncryptionUnavailable) {
		t.Fatalf("Target without key = %v configured=%v err=%v", target, configured, err)
	}

	wrongKey, err := New(st.DB(), testKey(0x33))
	if err != nil {
		t.Fatalf("New wrong key: %v", err)
	}
	wrongView, err := wrongKey.Get()
	if err != nil {
		t.Fatalf("Get wrong key: %v", err)
	}
	if !wrongView.Configured || !wrongView.Enabled || wrongView.Available || !wrongView.EncryptionAvailable || wrongView.Target != "" {
		t.Fatalf("view with wrong key: %+v", wrongView)
	}
	if _, _, err := wrongKey.Target(); !errors.Is(err, ErrCredentialsUnavailable) {
		t.Fatalf("Target with wrong key = %v, want ErrCredentialsUnavailable", err)
	}
	// Re-entering the complete configuration recovers without needing the old key.
	recovered, err := wrongKey.Save(Input{Enabled: true, URL: "https://new.example.com/dav", Username: "bob", Password: "new-secret"})
	if err != nil || recovered.Target != "https://new.example.com" || !recovered.Available {
		t.Fatalf("recover Save: %+v err=%v", recovered, err)
	}
	if _, _, err := svc.Target(); !errors.Is(err, ErrCredentialsUnavailable) {
		t.Fatalf("old key Target after re-encrypt = %v, want ErrCredentialsUnavailable", err)
	}
	// Delete works without a key because no ciphertext has to be read.
	if err := noKey.Delete(); err != nil {
		t.Fatalf("Delete without key: %v", err)
	}
	if view, err := svc.Get(); err != nil || view.Configured {
		t.Fatalf("Get after keyless Delete: %+v err=%v", view, err)
	}
}

func TestConfigValidationNeverLeaksInput(t *testing.T) {
	const (
		userCanary = "user-canary-91af"
		passCanary = "pass-canary-b71c"
		pathCanary = "private-path-canary-44de"
	)
	cases := []struct {
		name      string
		input     Input
		wantField string
		wantMsg   string
	}{
		{"empty first URL", Input{Enabled: true, Username: userCanary, Password: passCanary}, "url", "请填写"},
		{"non-loopback HTTP", Input{Enabled: true, URL: "http://dav.example.com/" + pathCanary, Username: userCanary, Password: passCanary}, "url", "HTTPS"},
		{"userinfo", Input{Enabled: true, URL: "https://user:pass@dav.example.com/" + pathCanary}, "url", "账号"},
		{"query", Input{Enabled: true, URL: "https://dav.example.com/" + pathCanary + "?token=" + passCanary}, "url", "查询参数"},
		{"fragment", Input{Enabled: true, URL: "https://dav.example.com/" + pathCanary + "#" + passCanary}, "url", "片段"},
		{"dot segment", Input{Enabled: true, URL: "https://dav.example.com/" + pathCanary + "/../secret"}, "url", "路径段"},
		{"bad username", Input{Enabled: true, URL: "https://dav.example.com/dav", Username: "bad:" + userCanary, Password: passCanary}, "username", "用户名无效"},
		{"password without user", Input{Enabled: true, URL: "https://dav.example.com/dav", Password: passCanary}, "username", "用户名"},
		{"clear username conflict", Input{Enabled: true, URL: "https://dav.example.com/dav", Username: userCanary, ClearUsername: true}, "username", "不能同时"},
		{"clear password conflict", Input{Enabled: true, URL: "https://dav.example.com/dav", Password: passCanary, ClearPassword: true}, "password", "不能同时"},
		{"oversize URL", Input{Enabled: true, URL: "https://dav.example.com/" + strings.Repeat("x", 3000)}, "url", "无效"},
		{"oversize password", Input{Enabled: true, URL: "https://dav.example.com/dav", Username: "u", Password: strings.Repeat("p", 1025)}, "password", "长度"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, st := newTestService(t, testKey(0x44))
			_, err := svc.Save(tc.input)
			var invalid *ValidationError
			if !errors.As(err, &invalid) {
				t.Fatalf("Save error = %v, want ValidationError", err)
			}
			if invalid.Field != tc.wantField || !strings.Contains(invalid.Message, tc.wantMsg) {
				t.Fatalf("ValidationError = %+v, want field=%q message containing %q", invalid, tc.wantField, tc.wantMsg)
			}
			for _, forbidden := range []string{userCanary, passCanary, pathCanary, "dav.example.com"} {
				if strings.Contains(invalid.Message, forbidden) {
					t.Fatalf("validation error leaked %q: %q", forbidden, invalid.Message)
				}
			}
			var count int
			if err := st.DB().QueryRow(`SELECT COUNT(*) FROM backup_webdav_config`).Scan(&count); err != nil || count != 0 {
				t.Fatalf("invalid Save wrote %d rows (err=%v)", count, err)
			}
			if _, err := st.DB().Exec(`INSERT INTO backup_webdav_config (id, enabled, url_enc, username_enc, password_enc, updated_at) VALUES (1, 1, 'x', 'x', 'x', 1)`); err != nil {
				t.Fatalf("seed invalid existing row: %v", err)
			}
			if _, err := svc.Save(Input{Enabled: true, ClearUsername: true, ClearPassword: true}); !errors.Is(err, ErrCredentialsUnavailable) {
				t.Fatalf("clearing credentials over unreadable row = %v, want ErrCredentialsUnavailable", err)
			}
		})
	}
}

func TestConfigClearUsernameKeepsPasswordIsRejected(t *testing.T) {
	svc, _ := newTestService(t, testKey(0x55))
	if _, err := svc.Save(Input{Enabled: true, URL: "https://dav.example.com/dav", Username: "alice", Password: "secret"}); err != nil {
		t.Fatalf("seed Save: %v", err)
	}
	_, err := svc.Save(Input{Enabled: true, ClearUsername: true})
	var invalid *ValidationError
	if !errors.As(err, &invalid) || invalid.Field != "username" {
		t.Fatalf("clear username keeping password = %v, want username ValidationError", err)
	}
	if saved, err := svc.Save(Input{Enabled: true, ClearUsername: true, ClearPassword: true}); err != nil || saved.UsernameConfigured || saved.PasswordConfigured {
		t.Fatalf("clear both: %+v err=%v", saved, err)
	}
}

func TestConfigLoopbackHTTPAndAnonymousAllowed(t *testing.T) {
	svc, _ := newTestService(t, testKey(0x66))
	saved, err := svc.Save(Input{Enabled: true, URL: "http://127.0.0.1:8080/dav/files", Username: "", Password: ""})
	if err != nil {
		t.Fatalf("Save loopback/anonymous: %v", err)
	}
	if saved.Target != "http://127.0.0.1:8080" || saved.UsernameConfigured || saved.PasswordConfigured || !saved.Enabled {
		t.Fatalf("loopback/anonymous view: %+v", saved)
	}
	target, configured, err := svc.Target()
	if err != nil || !configured || target == nil || target.DirectoryURL() != "http://127.0.0.1:8080/dav/files/" || target.Username() != "" {
		t.Fatalf("loopback/anonymous target = %v configured=%v err=%v", target, configured, err)
	}
}
