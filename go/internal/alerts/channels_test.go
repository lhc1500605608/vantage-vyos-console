package alerts

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"vantage/internal/config"
	"vantage/internal/hostfacts"
	"vantage/internal/model"
	"vantage/internal/store"
)

const testChannelKeyHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

func newAlertsDBFile(t *testing.T) (*sql.DB, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "alerts-channels.sqlite")
	st, err := store.Open(path)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st.DB(), path
}

func newChannelTestService(t *testing.T, cfg config.AlertsConfig, db *sql.DB, clock *testClock, health func(context.Context) hostfacts.Health, key string) *Service {
	t.Helper()
	if health == nil {
		health = func(context.Context) hostfacts.Health { return healthyHost() }
	}
	opts := Options{Now: clock.Now, Health: health, Hostname: "edge-test", Instance: "edge-test", DataKey: key}
	if cfg.GuardSocket != "" {
		opts.GuardStatus = func(context.Context) (*GuardStatus, error) { return nil, ErrGuardUnreachable }
	}
	svc, err := NewService(cfg, db, opts)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc
}

func mustCreateChannel(t *testing.T, svc *Service, name, url, secret string, enabled bool) *ChannelConfigView {
	t.Helper()
	view, err := svc.CreateChannel(context.Background(), ChannelCreateInput{Name: name, URL: url, Secret: secret, Enabled: &enabled})
	if err != nil {
		t.Fatalf("CreateChannel(%q): %v", name, err)
	}
	return view
}

func requireAppError(t *testing.T, err error, status int, code string) *model.AppError {
	t.Helper()
	var appErr *model.AppError
	if !errors.As(err, &appErr) {
		t.Fatalf("err = %v, want *model.AppError", err)
	}
	if appErr.Status != status || appErr.Code != code {
		t.Fatalf("app error = %d %s %q, want %d %s", appErr.Status, appErr.Code, appErr.Message, status, code)
	}
	return appErr
}

func expectedWebhookSignature(secret string, req recordedRequest) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(req.Header.Get("X-Vantage-Timestamp")))
	mac.Write([]byte("."))
	mac.Write(req.Body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func assertNoNeedles(t *testing.T, label, text string, needles []string) {
	t.Helper()
	for _, needle := range needles {
		if strings.Contains(text, needle) {
			t.Errorf("%s leaked plaintext %q", label, needle)
		}
	}
}

func assertDBFilesExclude(t *testing.T, db *sql.DB, dbPath string, needles []string) {
	t.Helper()
	if _, err := db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatalf("wal checkpoint: %v", err)
	}
	for _, path := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			t.Fatalf("read %s: %v", path, err)
		}
		assertNoNeedles(t, "database file "+filepath.Base(path), string(raw), needles)
	}
}

func TestChannelCRUDEncryptionRedactionAndSecretSemantics(t *testing.T) {
	recorder := &webhookRecorder{}
	server := httptest.NewServer(recorder.handler())
	defer server.Close()
	secretPath := "/hooks/secret-path-token"
	querySecret := "query-secret-value"
	signingSecret := "channel-signing-secret-value"
	rawURL := server.URL + secretPath + "?" + "token=" + querySecret

	db, dbPath := newAlertsDBFile(t)
	clock := newTestClock()
	svc := newChannelTestService(t, testConfig(""), db, clock, nil, testChannelKeyHex)
	ctx := context.Background()

	created, err := svc.CreateChannel(ctx, ChannelCreateInput{Name: "  运维群  ", URL: rawURL, Secret: signingSecret})
	if err != nil {
		t.Fatalf("CreateChannel: %v", err)
	}
	if !strings.HasPrefix(created.ID, "ch_") || created.Name != "运维群" || created.Source != ChannelSourceConfigured || !created.Editable ||
		!created.Enabled || !created.SecretConfigured || created.Type != "webhook" || created.Scheme != "http" || !created.HasQuery ||
		created.URL != server.URL+"/…" || created.CreatedAt == nil || created.UpdatedAt == nil {
		t.Fatalf("created view mismatch: %+v", created)
	}
	needles := []string{secretPath, "secret-path-token", querySecret, signingSecret, rawURL}
	createdJSON, _ := json.Marshal(created)
	assertNoNeedles(t, "create view JSON", string(createdJSON), needles)

	var urlEnc, secretEnc string
	if err := db.QueryRow(`SELECT url_enc, secret_enc FROM alerts_channels WHERE id = ?`, created.ID).Scan(&urlEnc, &secretEnc); err != nil {
		t.Fatalf("query encrypted columns: %v", err)
	}
	if !strings.HasPrefix(urlEnc, "enc:v1:") || !strings.HasPrefix(secretEnc, "enc:v1:") || urlEnc == rawURL || secretEnc == signingSecret {
		t.Fatalf("channel values are not encrypted at rest: url=%q secretPrefix=%q", urlEnc[:min(len(urlEnc), 12)], secretEnc[:min(len(secretEnc), 12)])
	}
	for _, needle := range append(needles, []string{server.URL + secretPath, signingSecret}...) {
		if strings.Contains(urlEnc, needle) || strings.Contains(secretEnc, needle) {
			t.Fatalf("ciphertext columns contain plaintext %q", needle)
		}
	}
	assertDBFilesExclude(t, db, dbPath, needles)

	list, err := svc.ListChannels(ctx)
	if err != nil {
		t.Fatalf("ListChannels: %v", err)
	}
	if len(list.Channels) != 1 || !list.EncryptionAvailable || list.EnvConfigured || list.Channels[0].ID != created.ID {
		t.Fatalf("list mismatch: %+v", list)
	}
	listJSON, _ := json.Marshal(list)
	assertNoNeedles(t, "channel list JSON", string(listJSON), needles)

	// Blank URL and blank secret on edit keep the stored encrypted values; disabling is allowed.
	newName := "值班群"
	blank := "   "
	disabled := false
	updated, err := svc.UpdateChannel(ctx, created.ID, ChannelUpdateInput{Name: &newName, URL: &blank, Secret: &blank, Enabled: &disabled})
	if err != nil {
		t.Fatalf("UpdateChannel keep values: %v", err)
	}
	if updated.Name != newName || updated.Enabled || !updated.SecretConfigured || updated.URL != server.URL+"/…" {
		t.Fatalf("updated view mismatch: %+v", updated)
	}
	// Explicit per-channel test of a disabled channel is allowed and proves URL + secret survived the blank edit.
	result, err := svc.SendTestChannel(ctx, created.ID)
	if err != nil {
		t.Fatalf("SendTestChannel: %v", err)
	}
	if !result.Delivered || result.Status != StatusDelivered || len(result.Channels) != 1 || result.Channels[0].ChannelID != created.ID {
		t.Fatalf("channel test result mismatch: %+v", result)
	}
	reqs := recorder.snapshot()
	if len(reqs) != 1 || reqs[0].Path != secretPath+"?token="+querySecret {
		t.Fatalf("unexpected webhook request: %+v", reqs)
	}
	if got := reqs[0].Header.Get("X-Vantage-Signature"); got != expectedWebhookSignature(signingSecret, reqs[0]) {
		t.Fatalf("signature after blank-secret edit = %q", got)
	}
	resultJSON, _ := json.Marshal(result)
	assertNoNeedles(t, "test result JSON", string(resultJSON), needles)

	// clearSecret removes the stored secret.
	clearSecret := true
	cleared, err := svc.UpdateChannel(ctx, created.ID, ChannelUpdateInput{ClearSecret: &clearSecret})
	if err != nil {
		t.Fatalf("UpdateChannel clearSecret: %v", err)
	}
	if cleared.SecretConfigured {
		t.Fatalf("secret must be cleared: %+v", cleared)
	}
	var secretNull sql.NullString
	if err := db.QueryRow(`SELECT secret_enc FROM alerts_channels WHERE id = ?`, created.ID).Scan(&secretNull); err != nil {
		t.Fatal(err)
	}
	if secretNull.Valid {
		t.Fatalf("secret_enc must be NULL after clearSecret, got %q", secretNull.String)
	}
	if result, err := svc.SendTestChannel(ctx, created.ID); err != nil || !result.Delivered {
		t.Fatalf("test after clearSecret: %+v err=%v", result, err)
	}
	if sig := recorder.snapshot()[1].Header.Get("X-Vantage-Signature"); sig != "" {
		t.Fatalf("unsigned channel sent signature header %q", sig)
	}
	// Setting a new secret re-enables signing.
	rotated := "rotated-signing-secret"
	newURL := server.URL + "/hooks/rotated-path"
	if updated, err = svc.UpdateChannel(ctx, created.ID, ChannelUpdateInput{URL: &newURL, Secret: &rotated}); err != nil {
		t.Fatalf("UpdateChannel rotate: %v", err)
	}
	if !updated.SecretConfigured || updated.HasQuery || updated.URL != server.URL+"/…" {
		t.Fatalf("rotated view mismatch: %+v", updated)
	}
	if result, err := svc.SendTestChannel(ctx, created.ID); err != nil || !result.Delivered {
		t.Fatalf("test after rotate: %+v err=%v", result, err)
	}
	reqs = recorder.snapshot()
	if reqs[2].Path != "/hooks/rotated-path" || reqs[2].Header.Get("X-Vantage-Signature") != expectedWebhookSignature(rotated, reqs[2]) {
		t.Fatalf("rotated request mismatch: path=%q", reqs[2].Path)
	}
	// The new ciphertext still never exposes the rotated URL or secret at rest.
	assertDBFilesExclude(t, db, dbPath, append(needles, "rotated-signing-secret", "/hooks/rotated-path"))

	// Delete stops the channel; a second delete and any test of it return not found.
	if err := svc.DeleteChannel(ctx, created.ID); err != nil {
		t.Fatalf("DeleteChannel: %v", err)
	}
	requireAppError(t, svc.DeleteChannel(ctx, created.ID), 404, "ALERTS_CHANNEL_NOT_FOUND")
	_, err = svc.SendTestChannel(ctx, created.ID)
	requireAppError(t, err, 404, "ALERTS_CHANNEL_NOT_FOUND")
	list, err = svc.ListChannels(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Channels) != 0 {
		t.Fatalf("channels after delete: %+v", list.Channels)
	}
}

func TestChannelValidationEncryptionRequiredAndReadOnlyEnv(t *testing.T) {
	envRecorder := &webhookRecorder{}
	envServer := httptest.NewServer(envRecorder.handler())
	defer envServer.Close()
	envURL := envServer.URL + "/env/secret-env-path?token=env-query-secret"
	envCfg := testConfig(envURL)
	envCfg.WebhookSecret = "env-signing-secret"
	ctx := context.Background()

	// Without VANTAGE_DATA_KEY persistent writes are rejected, env delivery still works.
	db := newAlertsDB(t)
	svc := newChannelTestService(t, envCfg, db, newTestClock(), nil, "")
	list, err := svc.ListChannels(ctx)
	if err != nil {
		t.Fatalf("ListChannels without key: %v", err)
	}
	if list.EncryptionAvailable || !list.EnvConfigured || len(list.Channels) != 1 || list.Channels[0].ID != EnvChannelID ||
		list.Channels[0].Editable || !list.Channels[0].SecretConfigured || !list.Channels[0].Enabled || list.Channels[0].URL != envServer.URL+"/…" {
		t.Fatalf("keyless channel list mismatch: %+v", list)
	}
	appErr := requireAppError(t, func() error {
		_, err := svc.CreateChannel(ctx, ChannelCreateInput{Name: "new", URL: "https://hooks.example.test/hook"})
		return err
	}(), 503, "ALERTS_ENCRYPTION_UNAVAILABLE")
	if !strings.Contains(appErr.Message, "VANTAGE_DATA_KEY") {
		t.Errorf("encryption error must name VANTAGE_DATA_KEY: %q", appErr.Message)
	}
	_, err = svc.UpdateChannel(ctx, "ch_0000000000000000", ChannelUpdateInput{Name: &[]string{"x"}[0]})
	requireAppError(t, err, 503, "ALERTS_ENCRYPTION_UNAVAILABLE")
	requireAppError(t, svc.DeleteChannel(ctx, "ch_0000000000000000"), 503, "ALERTS_ENCRYPTION_UNAVAILABLE")
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM alerts_channels`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("keyless create persisted rows: count=%d err=%v", count, err)
	}
	// Env channel remains fully functional without a data key.
	if result, err := svc.SendTest(ctx); err != nil || !result.Delivered || len(result.Channels) != 1 || result.Channels[0].ChannelID != EnvChannelID {
		t.Fatalf("keyless env SendTest: %+v err=%v", result, err)
	}
	if envRecorder.count() != 1 || envRecorder.snapshot()[0].Path != "/env/secret-env-path?token=env-query-secret" {
		t.Fatalf("keyless env delivery mismatch: count=%d", envRecorder.count())
	}
	if result, err := svc.SendTestChannel(ctx, EnvChannelID); err != nil || !result.Delivered || envRecorder.count() != 2 {
		t.Fatalf("env channel test: %+v err=%v", result, err)
	}

	// With a data key: env channel is listed read-only first, validation is strict and never echoes input.
	db2, _ := newAlertsDBFile(t)
	svc2 := newChannelTestService(t, envCfg, db2, newTestClock(), nil, testChannelKeyHex)
	list, err = svc2.ListChannels(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !list.EncryptionAvailable || len(list.Channels) != 1 || list.Channels[0].Source != ChannelSourceEnv || list.Channels[0].Editable {
		t.Fatalf("env channel view mismatch: %+v", list)
	}
	_, err = svc2.UpdateChannel(ctx, EnvChannelID, ChannelUpdateInput{Enabled: &[]bool{false}[0]})
	requireAppError(t, err, 409, "ALERTS_CHANNEL_READONLY")
	requireAppError(t, svc2.DeleteChannel(ctx, EnvChannelID), 409, "ALERTS_CHANNEL_READONLY")

	badInputs := []ChannelCreateInput{
		{Name: "", URL: "https://hooks.example.test/hook"},
		{Name: "   ", URL: "https://hooks.example.test/hook"},
		{Name: strings.Repeat("名", 65), URL: "https://hooks.example.test/hook"},
		{Name: "bad\nname", URL: "https://hooks.example.test/hook"},
		{Name: "bad\x00name", URL: "https://hooks.example.test/hook"},
		{Name: "missing-url", URL: ""},
		{Name: "remote-http", URL: "http://hooks.example.test/secret-http-path"},
		{Name: "ftp", URL: "ftp://hooks.example.test/secret-ftp-path"},
		{Name: "userinfo", URL: "https://user:pass@hooks.example.test/secret-userinfo-path"},
		{Name: "no-host", URL: "https:///hook"},
		{Name: "too-long", URL: "https://hooks.example.test/" + strings.Repeat("a", 2100)},
		{Name: "control-url", URL: "https://hooks.example.test/hook\nX-Injected: 1"},
		{Name: "long-secret", URL: "https://hooks.example.test/hook", Secret: strings.Repeat("s", 1025)},
		{Name: "control-secret", URL: "https://hooks.example.test/hook", Secret: "line\nbreak"},
	}
	for _, input := range badInputs {
		_, err := svc2.CreateChannel(ctx, input)
		appErr := requireAppError(t, err, 400, "ALERTS_CHANNEL_VALIDATION")
		for _, forbidden := range []string{"secret-http-path", "secret-ftp-path", "secret-userinfo-path", "user:pass", "hooks.example.test", "line\nbreak", strings.Repeat("s", 40)} {
			if strings.Contains(appErr.Message, forbidden) {
				t.Errorf("validation error for %q echoed input %q: %q", input.Name, forbidden, appErr.Message)
			}
		}
	}
	if err := db2.QueryRow(`SELECT COUNT(*) FROM alerts_channels`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("invalid inputs persisted rows: count=%d err=%v", count, err)
	}

	// Valid https URL and 64-rune name; duplicate names (case-insensitive) conflict.
	valid := mustCreateChannel(t, svc2, "ops-room", "https://hooks.example.test/hook/secret-valid-path?token=valid-query", "valid-secret", true)
	viewJSON, _ := json.Marshal(valid)
	assertNoNeedles(t, "valid channel view", string(viewJSON), []string{"secret-valid-path", "valid-query", "valid-secret", "hooks.example.test/hook"})
	if valid.Scheme != "https" || valid.Host != "hooks.example.test" || valid.URL != "https://hooks.example.test/…" || !valid.HasQuery {
		t.Fatalf("valid channel view mismatch: %+v", valid)
	}
	_, err = svc2.CreateChannel(ctx, ChannelCreateInput{Name: "OPS-ROOM", URL: "https://hooks.example.test/other"})
	requireAppError(t, err, 409, "ALERTS_CHANNEL_NAME_EXISTS")
	longName := strings.Repeat("通", 64)
	if _, err := svc2.CreateChannel(ctx, ChannelCreateInput{Name: longName, URL: "https://hooks.example.test/long-name"}); err != nil {
		t.Fatalf("64-rune name rejected: %v", err)
	}
	// The stored channel count is bounded so fan-out and synchronous tests stay bounded.
	for i := 2; i < maxStoredChannels; i++ {
		mustCreateChannel(t, svc2, fmt.Sprintf("limit-%02d", i), fmt.Sprintf("https://hooks.example.test/limit-%d", i), "", true)
	}
	_, err = svc2.CreateChannel(ctx, ChannelCreateInput{Name: "one-too-many", URL: "https://hooks.example.test/limit-extra"})
	requireAppError(t, err, 409, "ALERTS_CHANNEL_LIMIT")

	clearSecret := true
	_, err = svc2.UpdateChannel(ctx, valid.ID, ChannelUpdateInput{ClearSecret: &clearSecret, Secret: &[]string{"new-secret"}[0]})
	appErr = requireAppError(t, err, 400, "ALERTS_CHANNEL_VALIDATION")
	if strings.Contains(appErr.Message, "new-secret") {
		t.Errorf("clearSecret conflict leaked secret: %q", appErr.Message)
	}
	_, err = svc2.UpdateChannel(ctx, valid.ID, ChannelUpdateInput{Name: &[]string{"  "}[0]})
	requireAppError(t, err, 400, "ALERTS_CHANNEL_VALIDATION")
	badURL := "http://hooks.example.test/secret-update-path"
	_, err = svc2.UpdateChannel(ctx, valid.ID, ChannelUpdateInput{URL: &badURL})
	requireAppError(t, err, 400, "ALERTS_CHANNEL_VALIDATION")
	list, err = svc2.ListChannels(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Channels) != maxStoredChannels+1 || list.Channels[1].ID != valid.ID || list.Channels[1].URL != "https://hooks.example.test/…" || !list.Channels[1].SecretConfigured {
		t.Fatalf("rejected update mutated channel: %+v", list.Channels)
	}
	for _, id := range []string{"ch_ffffffffffffffff", "../env", "env ", "ch_x"} {
		_, err = svc2.UpdateChannel(ctx, id, ChannelUpdateInput{Name: &[]string{"x"}[0]})
		requireAppError(t, err, 404, "ALERTS_CHANNEL_NOT_FOUND")
		_, testErr := svc2.SendTestChannel(ctx, id)
		requireAppError(t, testErr, 404, "ALERTS_CHANNEL_NOT_FOUND")
		requireAppError(t, svc2.DeleteChannel(ctx, id), 404, "ALERTS_CHANNEL_NOT_FOUND")
	}
}

func TestChannelStartupFailsClosedWithoutMatchingKey(t *testing.T) {
	ctx := context.Background()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer server.Close()
	secretPath := "/hooks/secret-startup-path"
	signingSecret := "startup-signing-secret"
	db, dbPath := newAlertsDBFile(t)
	svc := newChannelTestService(t, testConfig(""), db, newTestClock(), nil, testChannelKeyHex)
	if _, err := svc.CreateChannel(ctx, ChannelCreateInput{Name: "startup", URL: server.URL + secretPath + "?token=startup-query", Secret: signingSecret}); err != nil {
		t.Fatal(err)
	}
	opts := Options{Now: newTestClock().Now, Health: func(context.Context) hostfacts.Health { return healthyHost() }, GuardStatus: func(context.Context) (*GuardStatus, error) { return nil, ErrGuardUnreachable }}
	needles := []string{secretPath, "startup-query", signingSecret, server.URL + secretPath}

	_, err := NewService(testConfig(""), db, opts)
	if err == nil {
		t.Fatal("NewService without data key must fail closed when channels exist")
	}
	if !strings.Contains(err.Error(), "VANTAGE_DATA_KEY") {
		t.Errorf("missing-key startup error should mention VANTAGE_DATA_KEY: %v", err)
	}
	assertNoNeedles(t, "startup error without key", err.Error(), needles)

	wrong := strings.Repeat("ff", 32)
	opts.DataKey = wrong
	_, err = NewService(testConfig(""), db, opts)
	if err == nil {
		t.Fatal("NewService with wrong data key must fail closed when channels exist")
	}
	assertNoNeedles(t, "startup error with wrong key", err.Error(), needles)

	opts.DataKey = "short"
	if _, err = NewService(testConfig(""), db, opts); err == nil {
		t.Fatal("NewService with invalid data key must fail")
	}

	opts.DataKey = testChannelKeyHex
	restarted, err := NewService(testConfig(""), db, opts)
	if err != nil {
		t.Fatalf("NewService with matching key: %v", err)
	}
	list, err := restarted.ListChannels(ctx)
	if err != nil || len(list.Channels) != 1 || list.Channels[0].URL != server.URL+"/…" || !list.Channels[0].SecretConfigured {
		t.Fatalf("restart did not load encrypted channel: %+v err=%v", list, err)
	}
	assertDBFilesExclude(t, db, dbPath, []string{secretPath, "startup-query", signingSecret})
}

func TestChannelMultiDeliveryDisableDeleteAndTestIsolation(t *testing.T) {
	envRec := &webhookRecorder{}
	envSrv := httptest.NewServer(envRec.handler())
	defer envSrv.Close()
	aRec := &webhookRecorder{}
	aSrv := httptest.NewServer(aRec.handler())
	defer aSrv.Close()
	bRec := &webhookRecorder{}
	bSrv := httptest.NewServer(bRec.handler())
	defer bSrv.Close()

	cfg := testConfig(envSrv.URL + "/env/secret-env-path?token=env-query")
	cfg.WebhookSecret = "env-signing-secret"
	clock := newTestClock()
	svc := newChannelTestService(t, cfg, newAlertsDB(t), clock, nil, testChannelKeyHex)
	ctx := context.Background()
	aPath := "/a/secret-a-path?token=a-query"
	a := mustCreateChannel(t, svc, "通道A", aSrv.URL+aPath, "secret-a", true)
	bPath := "/b/secret-b-path"
	b := mustCreateChannel(t, svc, "通道B", bSrv.URL+bPath, "", true)

	// Fan-out: env + A + B all receive the same event, each with its own URL/secret.
	result, err := svc.SendTest(ctx)
	if err != nil {
		t.Fatalf("SendTest: %v", err)
	}
	if !result.OK || !result.Delivered || result.Status != StatusDelivered || result.Attempts != 1 || len(result.Channels) != 3 {
		t.Fatalf("fan-out test result mismatch: %+v", result)
	}
	if envRec.count() != 1 || aRec.count() != 1 || bRec.count() != 1 {
		t.Fatalf("fan-out counts env=%d a=%d b=%d, want 1/1/1", envRec.count(), aRec.count(), bRec.count())
	}
	envReq, aReq, bReq := envRec.snapshot()[0], aRec.snapshot()[0], bRec.snapshot()[0]
	if envReq.Path != "/env/secret-env-path?token=env-query" || aReq.Path != aPath || bReq.Path != bPath {
		t.Fatalf("fan-out paths mismatch: env=%q a=%q b=%q", envReq.Path, aReq.Path, bReq.Path)
	}
	if envReq.Header.Get("X-Vantage-Event") != result.EventID || aReq.Header.Get("X-Vantage-Event") != result.EventID || bReq.Header.Get("X-Vantage-Event") != result.EventID {
		t.Fatalf("fan-out event ids differ: env=%q a=%q b=%q want %q", envReq.Header.Get("X-Vantage-Event"), aReq.Header.Get("X-Vantage-Event"), bReq.Header.Get("X-Vantage-Event"), result.EventID)
	}
	if envReq.Header.Get("X-Vantage-Signature") != expectedWebhookSignature("env-signing-secret", envReq) {
		t.Errorf("env signature mismatch")
	}
	if aReq.Header.Get("X-Vantage-Signature") != expectedWebhookSignature("secret-a", aReq) {
		t.Errorf("channel A signature mismatch")
	}
	if bReq.Header.Get("X-Vantage-Signature") != "" {
		t.Errorf("unsigned channel B must not carry a signature")
	}
	rawResult, _ := json.Marshal(result)
	assertNoNeedles(t, "multi test result", string(rawResult), []string{"secret-env-path", "env-query", "env-signing-secret", "secret-a-path", "a-query", "secret-a", "secret-b-path"})

	status, err := svc.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !status.Enabled || !status.Configured || len(status.Channels) != 3 || len(status.RecentDeliveries) != 1 || len(status.RecentDeliveries[0].Targets) != 3 {
		t.Fatalf("status after fan-out mismatch: %+v", status)
	}
	for _, target := range status.RecentDeliveries[0].Targets {
		if target.Status != StatusDelivered || target.Attempts != 1 {
			t.Errorf("delivered target mismatch: %+v", target)
		}
	}
	rawStatus, _ := json.Marshal(status)
	assertNoNeedles(t, "status JSON", string(rawStatus), []string{"secret-env-path", "env-query", "env-signing-secret", "secret-a-path", "a-query", "secret-a", "secret-b-path"})

	// Disabling B stops fan-out to B immediately; a per-channel test still reaches B once.
	off := false
	if _, err := svc.UpdateChannel(ctx, b.ID, ChannelUpdateInput{Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	result, err = svc.SendTest(ctx)
	if err != nil || !result.Delivered || len(result.Channels) != 2 {
		t.Fatalf("SendTest after disable B: %+v err=%v", result, err)
	}
	if envRec.count() != 2 || aRec.count() != 2 || bRec.count() != 1 {
		t.Fatalf("disable B counts env=%d a=%d b=%d, want 2/2/1", envRec.count(), aRec.count(), bRec.count())
	}
	perChannel, err := svc.SendTestChannel(ctx, b.ID)
	if err != nil {
		t.Fatalf("SendTestChannel disabled B: %v", err)
	}
	if !perChannel.Delivered || len(perChannel.Channels) != 1 || perChannel.Channels[0].ChannelID != b.ID || perChannel.Channels[0].ChannelName != "通道B" {
		t.Fatalf("per-channel test mismatch: %+v", perChannel)
	}
	if envRec.count() != 2 || aRec.count() != 2 || bRec.count() != 2 {
		t.Fatalf("per-channel test leaked to other channels: env=%d a=%d b=%d", envRec.count(), aRec.count(), bRec.count())
	}
	// Re-enable B: fan-out includes it again.
	on := true
	if _, err := svc.UpdateChannel(ctx, b.ID, ChannelUpdateInput{Enabled: &on}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SendTest(ctx); err != nil {
		t.Fatal(err)
	}
	if envRec.count() != 3 || aRec.count() != 3 || bRec.count() != 3 {
		t.Fatalf("re-enable B counts env=%d a=%d b=%d, want 3/3/3", envRec.count(), aRec.count(), bRec.count())
	}
	// Delete A: fan-out only reaches env + B, historical targets stay visible.
	if err := svc.DeleteChannel(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SendTest(ctx); err != nil {
		t.Fatal(err)
	}
	if envRec.count() != 4 || aRec.count() != 3 || bRec.count() != 4 {
		t.Fatalf("delete A counts env=%d a=%d b=%d, want 4/3/4", envRec.count(), aRec.count(), bRec.count())
	}
	status, err = svc.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(status.Channels) != 2 || status.Channels[0].ID != EnvChannelID || status.Channels[1].ID != b.ID {
		t.Fatalf("channels after delete A: %+v", status.Channels)
	}
	// Historical delivery of the previous event still names A in its targets.
	older := status.RecentDeliveries[1]
	foundA := false
	for _, target := range older.Targets {
		if target.ChannelID == a.ID {
			foundA = true
			if target.ChannelName != "通道A" || target.Status != StatusDelivered {
				t.Errorf("historical target A mismatch: %+v", target)
			}
		}
	}
	if !foundA {
		t.Errorf("historical targets lost deleted channel A: %+v", older.Targets)
	}
}

func TestChannelOnlyEventsAndRealtimeChannelState(t *testing.T) {
	recorder := &webhookRecorder{}
	server := httptest.NewServer(recorder.handler())
	defer server.Close()
	cfg := testConfig("")
	clock := newTestClock()
	health := func(context.Context) hostfacts.Health { return memoryHealth(95, 100) }
	svc := newChannelTestService(t, cfg, newAlertsDB(t), clock, health, testChannelKeyHex)
	ctx := context.Background()
	channelPath := "/events/secret-event-path?token=event-query"
	ch := mustCreateChannel(t, svc, "事件通道", server.URL+channelPath, "event-signing-secret", true)

	status, err := svc.CheckNow(ctx)
	if err != nil {
		t.Fatalf("CheckNow: %v", err)
	}
	if !status.Enabled || !status.Configured || len(status.ActiveConditions) != 1 || status.ActiveConditions[0].Key != "health.memory" || !status.ActiveConditions[0].Notified {
		t.Fatalf("channel-only check mismatch: %+v", status)
	}
	if due, err := svc.ProcessDue(ctx); err != nil || due != 1 {
		t.Fatalf("ProcessDue = %d, %v, want 1", due, err)
	}
	reqs := recorder.snapshot()
	if len(reqs) != 1 || reqs[0].Path != channelPath {
		t.Fatalf("real event was not delivered to configured channel: %+v", reqs)
	}
	var payload StoredEvent
	if err := json.Unmarshal(reqs[0].Body, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Event != "health.memory.high" || payload.Severity != SeverityWarning || status.ActiveConditions[0].LastEventID == nil || payload.ID != *status.ActiveConditions[0].LastEventID {
		t.Fatalf("event payload mismatch: %+v (lastEventId=%v)", payload, status.ActiveConditions[0].LastEventID)
	}
	if reqs[0].Header.Get("X-Vantage-Signature") != expectedWebhookSignature("event-signing-secret", reqs[0]) {
		t.Errorf("real event signature mismatch")
	}
	status, err = svc.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(status.RecentDeliveries) != 1 || status.RecentDeliveries[0].Status != StatusDelivered || status.RecentDeliveries[0].Event != "health.memory.high" ||
		len(status.RecentDeliveries[0].Targets) != 1 || status.RecentDeliveries[0].Targets[0].ChannelID != ch.ID {
		t.Fatalf("real event delivery row mismatch: %+v", status.RecentDeliveries)
	}
	rawStatus, _ := json.Marshal(status)
	assertNoNeedles(t, "channel-only status", string(rawStatus), []string{"secret-event-path", "event-query", "event-signing-secret"})

	// Disabling the only channel turns alerting off; no new events are queued and test returns ErrNotConfigured.
	off := false
	if _, err := svc.UpdateChannel(ctx, ch.ID, ChannelUpdateInput{Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	status, err = svc.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if status.Enabled || status.Configured {
		t.Fatalf("disabled channel must disable alerting: %+v", status)
	}
	if _, err := svc.SendTest(ctx); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("SendTest with all channels disabled = %v, want ErrNotConfigured", err)
	}
	clock.Advance(10 * time.Minute)
	if _, err := svc.CheckNow(ctx); err != nil {
		t.Fatal(err)
	}
	if due, err := svc.ProcessDue(ctx); err != nil || due != 0 || recorder.count() != 1 {
		t.Fatalf("disabled channel still received events: due=%d err=%v count=%d", due, err, recorder.count())
	}
}

func TestChannelRetryOnlyFailedTargetAndDisableCancelsPending(t *testing.T) {
	ctx := context.Background()

	// A fails its first attempt then succeeds; B always succeeds. Retrying only touches A.
	aRec := &webhookRecorder{}
	var aMu sync.Mutex
	aFails := true
	aRec.respond = func(w http.ResponseWriter, r *http.Request) {
		aMu.Lock()
		fail := aFails
		aMu.Unlock()
		if fail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}
	aSrv := httptest.NewServer(aRec.handler())
	defer aSrv.Close()
	bRec := &webhookRecorder{}
	bSrv := httptest.NewServer(bRec.handler())
	defer bSrv.Close()
	clock := newTestClock()
	svc := newChannelTestService(t, testConfig(""), newAlertsDB(t), clock, nil, testChannelKeyHex)
	a := mustCreateChannel(t, svc, "A", aSrv.URL+"/a", "", true)
	mustCreateChannel(t, svc, "B", bSrv.URL+"/b", "", true)

	result, err := svc.SendTest(ctx)
	if err != nil {
		t.Fatalf("SendTest: %v", err)
	}
	if result.Delivered || result.OK || result.Status != StatusPending || result.Attempts != 1 || result.HTTPStatus == nil || *result.HTTPStatus != 500 {
		t.Fatalf("partial retry result mismatch: %+v", result)
	}
	if len(result.Channels) != 2 {
		t.Fatalf("targets = %+v", result.Channels)
	}
	for _, target := range result.Channels {
		switch target.ChannelID {
		case a.ID:
			if target.Status != StatusPending || target.Attempts != 1 || target.LastError == nil || *target.LastError != "HTTP 500" {
				t.Errorf("A target mismatch: %+v", target)
			}
		default:
			if target.Status != StatusDelivered || target.Attempts != 1 {
				t.Errorf("B target mismatch: %+v", target)
			}
		}
	}
	if aRec.count() != 1 || bRec.count() != 1 {
		t.Fatalf("initial counts a=%d b=%d, want 1/1", aRec.count(), bRec.count())
	}
	status, err := svc.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(status.RecentDeliveries) != 1 || status.RecentDeliveries[0].Status != StatusPending || status.Queue.Pending != 1 || status.Queue.Failed != 0 {
		t.Fatalf("aggregate pending mismatch: %+v", status.RecentDeliveries)
	}
	// Not due yet (base backoff 5s): neither target is retried.
	clock.Advance(4 * time.Second)
	if due, err := svc.ProcessDue(ctx); err != nil || due != 0 || aRec.count() != 1 || bRec.count() != 1 {
		t.Fatalf("early retry: due=%d err=%v a=%d b=%d", due, err, aRec.count(), bRec.count())
	}
	aMu.Lock()
	aFails = false
	aMu.Unlock()
	clock.Advance(time.Second)
	if due, err := svc.ProcessDue(ctx); err != nil || due != 1 {
		t.Fatalf("retry due = %d, %v, want 1", due, err)
	}
	if aRec.count() != 2 || bRec.count() != 1 {
		t.Fatalf("retry must only touch A: a=%d b=%d, want 2/1", aRec.count(), bRec.count())
	}
	status, err = svc.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	delivery := status.RecentDeliveries[0]
	if delivery.Status != StatusDelivered || delivery.Attempts != 2 || delivery.LastError != nil || delivery.DeliveredAt == nil || status.Queue.Pending != 0 {
		t.Fatalf("aggregate delivered mismatch: %+v queue=%+v", delivery, status.Queue)
	}
	for _, target := range delivery.Targets {
		if target.Status != StatusDelivered {
			t.Errorf("target not delivered: %+v", target)
		}
		if target.ChannelID == a.ID && (target.Attempts != 2 || target.LastError != nil) {
			t.Errorf("A target after retry mismatch: %+v", target)
		}
		if target.ChannelID != a.ID && target.Attempts != 1 {
			t.Errorf("B target was retried: %+v", target)
		}
	}

	// Permanent partial failure aggregates to failed; the two delivered targets are preserved.
	cRec := &webhookRecorder{}
	cRec.respond = func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusUnauthorized) }
	cSrv := httptest.NewServer(cRec.handler())
	defer cSrv.Close()
	mustCreateChannel(t, svc, "C", cSrv.URL+"/c", "", true)
	result, err = svc.SendTest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if result.Delivered || result.Status != StatusFailed || result.OK {
		t.Fatalf("partial permanent failure mismatch: %+v", result)
	}
	status, err = svc.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	delivery = status.RecentDeliveries[0]
	if delivery.Status != StatusFailed || delivery.LastError == nil || *delivery.LastError != "HTTP 401 (permanent)" || delivery.DeliveredAt != nil || status.Queue.Failed != 1 {
		t.Fatalf("aggregate permanent failure mismatch: %+v queue=%+v", delivery, status.Queue)
	}
	deliveredTargets, failedTargets := 0, 0
	for _, target := range delivery.Targets {
		switch target.Status {
		case StatusDelivered:
			deliveredTargets++
		case StatusFailed:
			failedTargets++
		}
	}
	if deliveredTargets != 2 || failedTargets != 1 {
		t.Fatalf("partial failure targets delivered=%d failed=%d, want 2/1: %+v", deliveredTargets, failedTargets, delivery.Targets)
	}

	// Disabling a channel with a still-pending target stops retries for that event.
	clock2 := newTestClock()
	dRec := &webhookRecorder{}
	dRec.respond = func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusBadGateway) }
	dSrv := httptest.NewServer(dRec.handler())
	defer dSrv.Close()
	svc2 := newChannelTestService(t, testConfig(""), newAlertsDB(t), clock2, nil, testChannelKeyHex)
	d := mustCreateChannel(t, svc2, "D", dSrv.URL+"/d", "", true)
	result, err = svc2.SendTest(ctx)
	if err != nil || result.Status != StatusPending {
		t.Fatalf("pending seed: %+v err=%v", result, err)
	}
	off := false
	if _, err := svc2.UpdateChannel(ctx, d.ID, ChannelUpdateInput{Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	status, err = svc2.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	delivery = status.RecentDeliveries[0]
	if delivery.Status != StatusFailed || delivery.LastError == nil || *delivery.LastError != "channel disabled" || status.Queue.Pending != 0 || status.Queue.Failed != 1 {
		t.Fatalf("disabled pending target mismatch: %+v queue=%+v", delivery, status.Queue)
	}
	clock2.Advance(10 * time.Minute)
	if due, err := svc2.ProcessDue(ctx); err != nil || due != 0 || dRec.count() != 1 {
		t.Fatalf("disabled target retried: due=%d err=%v count=%d", due, err, dRec.count())
	}
	// Re-enabling does not resurrect the cancelled delivery, but new events flow again.
	on := true
	if _, err := svc2.UpdateChannel(ctx, d.ID, ChannelUpdateInput{Enabled: &on}); err != nil {
		t.Fatal(err)
	}
	if due, err := svc2.ProcessDue(ctx); err != nil || due != 0 || dRec.count() != 1 {
		t.Fatalf("cancelled target resurrected: due=%d err=%v count=%d", due, err, dRec.count())
	}
	dRec.mu.Lock()
	dRec.respond = nil
	dRec.mu.Unlock()
	if result, err = svc2.SendTest(ctx); err != nil || !result.Delivered || dRec.count() != 2 {
		t.Fatalf("new event after re-enable: %+v err=%v count=%d", result, err, dRec.count())
	}

	// Deleting a channel with a pending target cancels it terminally.
	clock3 := newTestClock()
	eRec := &webhookRecorder{}
	eRec.respond = func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }
	eSrv := httptest.NewServer(eRec.handler())
	defer eSrv.Close()
	svc3 := newChannelTestService(t, testConfig(""), newAlertsDB(t), clock3, nil, testChannelKeyHex)
	e := mustCreateChannel(t, svc3, "E", eSrv.URL+"/e", "", true)
	if result, err = svc3.SendTest(ctx); err != nil || result.Status != StatusPending {
		t.Fatalf("pending seed E: %+v err=%v", result, err)
	}
	if err := svc3.DeleteChannel(ctx, e.ID); err != nil {
		t.Fatal(err)
	}
	status, err = svc3.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	delivery = status.RecentDeliveries[0]
	if delivery.Status != StatusFailed || delivery.LastError == nil || *delivery.LastError != "channel deleted" || len(delivery.Targets) != 1 || delivery.Targets[0].ChannelName != "E" {
		t.Fatalf("deleted pending target mismatch: %+v", delivery)
	}
	clock3.Advance(10 * time.Minute)
	if due, err := svc3.ProcessDue(ctx); err != nil || due != 0 || eRec.count() != 1 {
		t.Fatalf("deleted target retried: due=%d err=%v count=%d", due, err, eRec.count())
	}
}

func TestLegacyPendingDeliveryAdoptedByEnvChannel(t *testing.T) {
	envRec := &webhookRecorder{}
	envSrv := httptest.NewServer(envRec.handler())
	defer envSrv.Close()
	db := newAlertsDB(t)
	clock := newTestClock()
	svc := newChannelTestService(t, testConfig(envSrv.URL+"/legacy/secret-legacy-path"), db, clock, nil, testChannelKeyHex)
	event := StoredEvent{ID: "legacy-1", Event: "health.memory.high", Severity: SeverityWarning, Title: "旧事件", Message: "旧事件", Instance: "edge-test", Hostname: "edge-test", Timestamp: clock.Now().UnixMilli(), Metadata: map[string]any{}}
	payload, _ := json.Marshal(event)
	if _, err := db.Exec(`INSERT INTO alerts_deliveries(event_id, event, severity, title, message, payload_json, status, attempts, created_at, next_attempt_at)
		VALUES('legacy-1', ?, ?, ?, ?, ?, 'pending', 1, ?, 0)`, event.Event, event.Severity, event.Title, event.Message, string(payload), event.Timestamp); err != nil {
		t.Fatalf("seed legacy row: %v", err)
	}
	ctx := context.Background()
	due, err := svc.ProcessDue(ctx)
	if err != nil || due != 1 {
		t.Fatalf("ProcessDue legacy = %d, %v, want 1", due, err)
	}
	if envRec.count() != 1 {
		t.Fatalf("legacy event requests = %d, want 1", envRec.count())
	}
	var sent StoredEvent
	if err := json.Unmarshal(envRec.snapshot()[0].Body, &sent); err != nil || sent.ID != "legacy-1" || sent.Event != "health.memory.high" {
		t.Fatalf("legacy payload mismatch: %+v err=%v", sent, err)
	}
	status, err := svc.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(status.RecentDeliveries) != 1 {
		t.Fatalf("legacy deliveries = %+v", status.RecentDeliveries)
	}
	delivery := status.RecentDeliveries[0]
	if delivery.Status != StatusDelivered || delivery.Attempts != 2 || len(delivery.Targets) != 1 || delivery.Targets[0].ChannelID != EnvChannelID ||
		delivery.Targets[0].Status != StatusDelivered || delivery.Targets[0].Attempts != 2 || delivery.Targets[0].Source != ChannelSourceEnv {
		t.Fatalf("legacy adoption result mismatch: %+v", delivery)
	}
}

// ── HTTP API tests ──────────────────────────────────────────────────────────

func TestAlertsHTTPChannelsCRUDTestRBACAndAudit(t *testing.T) {
	var logBuf strings.Builder
	var logMu sync.Mutex
	log.SetOutput(writerFunc(func(p []byte) (int, error) {
		logMu.Lock()
		defer logMu.Unlock()
		return logBuf.Write(p)
	}))
	defer log.SetOutput(os.Stderr)

	envRec := &webhookRecorder{}
	envSrv := httptest.NewServer(envRec.handler())
	defer envSrv.Close()
	chanRec := &webhookRecorder{}
	chanSrv := httptest.NewServer(chanRec.handler())
	defer chanSrv.Close()
	envPath := "/env/secret-env-path"
	envQuery := "env-query-secret"
	envSecret := "env-signing-secret"
	envURL := envSrv.URL + envPath + "?token=" + envQuery

	app := startAlertsApp(t, map[string]string{
		"VANTAGE_DATA_KEY":     testChannelKeyHex,
		"ALERT_WEBHOOK_URL":    envURL,
		"ALERT_WEBHOOK_SECRET": envSecret,
		"ALERT_GUARD_SOCKET":   "off",
		"ALERT_MEMORY_PERCENT": "100",
		"ALERT_DISK_PERCENT":   "100",
		"ALERT_TEMP_C":         "200",
	})
	anonymous := &http.Client{Timeout: 10 * time.Second}
	viewer := app.login(t, "viewer", "view-demo")
	operator := app.login(t, "operator", "ops-demo")
	admin := app.login(t, "admin", "admin")

	// Unauthorized roles cannot list, create, edit, delete or test channels.
	for name, client := range map[string]*http.Client{"anonymous": anonymous, "viewer": viewer, "operator": operator} {
		if status, _ := app.do(t, client, http.MethodGet, "/api/alerts/channels", "", false); status != http.StatusUnauthorized && status != http.StatusForbidden {
			t.Errorf("%s GET channels = %d, want 401/403", name, status)
		}
		if status, _ := app.do(t, client, http.MethodPost, "/api/alerts/channels", `{"name":"x","url":"https://hooks.example.test/hook"}`, true); status != http.StatusUnauthorized && status != http.StatusForbidden {
			t.Errorf("%s POST channels = %d, want 401/403", name, status)
		}
		if status, _ := app.do(t, client, http.MethodPut, "/api/alerts/channels/env", `{"name":"x"}`, true); status != http.StatusUnauthorized && status != http.StatusForbidden {
			t.Errorf("%s PUT channels = %d, want 401/403", name, status)
		}
		if status, _ := app.do(t, client, http.MethodDelete, "/api/alerts/channels/env", "", true); status != http.StatusUnauthorized && status != http.StatusForbidden {
			t.Errorf("%s DELETE channels = %d, want 401/403", name, status)
		}
		if status, _ := app.do(t, client, http.MethodPost, "/api/alerts/channels/env/test", `{}`, true); status != http.StatusUnauthorized && status != http.StatusForbidden {
			t.Errorf("%s POST channel test = %d, want 401/403", name, status)
		}
	}
	if envRec.count() != 0 || chanRec.count() != 0 {
		t.Fatalf("unauthorized channel requests reached webhooks: env=%d chan=%d", envRec.count(), chanRec.count())
	}

	// CSRF header is required for channel writes.
	if status, raw := app.do(t, admin, http.MethodPost, "/api/alerts/channels", `{"name":"x","url":"https://hooks.example.test/hook"}`, false); status != http.StatusForbidden || !strings.Contains(string(raw), "CSRF_FAILED") {
		t.Fatalf("channel create without CSRF header = %d body=%s", status, raw)
	}

	// List includes the read-only env channel without leaking anything.
	status, raw := app.do(t, admin, http.MethodGet, "/api/alerts/channels", "", false)
	if status != http.StatusOK {
		t.Fatalf("GET channels = %d body=%s", status, raw)
	}
	var list ChannelListView
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatalf("decode channel list: %v (%s)", err, raw)
	}
	if !list.EncryptionAvailable || !list.EnvConfigured || len(list.Channels) != 1 || list.Channels[0].ID != EnvChannelID || list.Channels[0].Editable ||
		list.Channels[0].Source != ChannelSourceEnv || !list.Channels[0].SecretConfigured || !list.Channels[0].Enabled || list.Channels[0].URL != envSrv.URL+"/…" {
		t.Fatalf("initial channel list mismatch: %+v", list)
	}
	assertNoNeedles(t, "GET channels response", string(raw), []string{envPath, "secret-env-path", envQuery, envSecret})

	// Create a channel with a secret-path URL and signing secret.
	chanPath := "/hooks/secret-path-token"
	chanQuery := "query-secret-value"
	chanSecret := "channel-signing-secret"
	createBody := fmt.Sprintf(`{"name":"运维通道","url":%q,"secret":%q}`, chanSrv.URL+chanPath+"?token="+chanQuery, chanSecret)
	status, raw = app.do(t, admin, http.MethodPost, "/api/alerts/channels", createBody, true)
	if status != http.StatusCreated {
		t.Fatalf("POST channels = %d body=%s", status, raw)
	}
	var created ChannelConfigView
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatalf("decode created channel: %v (%s)", err, raw)
	}
	if !strings.HasPrefix(created.ID, "ch_") || created.Name != "运维通道" || created.URL != chanSrv.URL+"/…" || !created.HasQuery || !created.Enabled || !created.SecretConfigured || !created.Editable {
		t.Fatalf("created channel mismatch: %+v", created)
	}
	assertNoNeedles(t, "POST channels response", string(raw), []string{chanPath, "secret-path-token", chanQuery, chanSecret})

	// Validation errors are 400 and never echo the submitted URL/secret.
	status, raw = app.do(t, admin, http.MethodPost, "/api/alerts/channels", `{"name":"bad","url":"http://hooks.example.test/secret-http-path"}`, true)
	if status != http.StatusBadRequest {
		t.Fatalf("invalid URL create = %d body=%s", status, raw)
	}
	var envelope errorEnvelope
	if err := json.Unmarshal(raw, &envelope); err != nil || envelope.Error.Code != "ALERTS_CHANNEL_VALIDATION" {
		t.Fatalf("invalid URL error envelope mismatch: %s", raw)
	}
	assertNoNeedles(t, "validation error response", string(raw), []string{"secret-http-path", "hooks.example.test"})
	status, raw = app.do(t, admin, http.MethodPost, "/api/alerts/channels", `{"name":"bad","url":"https://user:pass@hooks.example.test/secret-userinfo"}`, true)
	if status != http.StatusBadRequest {
		t.Fatalf("userinfo create = %d body=%s", status, raw)
	}
	assertNoNeedles(t, "userinfo error response", string(raw), []string{"user:pass", "secret-userinfo", "hooks.example.test"})
	status, raw = app.do(t, admin, http.MethodPost, "/api/alerts/channels", `{"name":"运维通道","url":"https://hooks.example.test/dup"}`, true)
	if status != http.StatusConflict || !strings.Contains(string(raw), "ALERTS_CHANNEL_NAME_EXISTS") {
		t.Fatalf("duplicate name create = %d body=%s", status, raw)
	}
	status, _ = app.do(t, admin, http.MethodPost, "/api/alerts/channels", `{"name":"x","url":"https://hooks.example.test/x","bogus":true}`, true)
	if status != http.StatusBadRequest {
		t.Fatalf("unknown field create = %d, want 400", status)
	}

	// Test the env channel: only env receives.
	status, raw = app.do(t, admin, http.MethodPost, "/api/alerts/channels/env/test", `{}`, true)
	if status != http.StatusOK {
		t.Fatalf("POST env channel test = %d body=%s", status, raw)
	}
	var testResult TestResult
	if err := json.Unmarshal(raw, &testResult); err != nil || !testResult.Delivered || len(testResult.Channels) != 1 || testResult.Channels[0].ChannelID != EnvChannelID {
		t.Fatalf("env channel test result mismatch: %s", raw)
	}
	if envRec.count() != 1 || chanRec.count() != 0 {
		t.Fatalf("env channel test reached wrong webhook: env=%d chan=%d", envRec.count(), chanRec.count())
	}

	// Test the configured channel: only it receives, signed with its secret.
	status, raw = app.do(t, admin, http.MethodPost, "/api/alerts/channels/"+created.ID+"/test", `{}`, true)
	if status != http.StatusOK {
		t.Fatalf("POST channel test = %d body=%s", status, raw)
	}
	testResult = TestResult{}
	if err := json.Unmarshal(raw, &testResult); err != nil || !testResult.Delivered || testResult.Status != StatusDelivered || len(testResult.Channels) != 1 || testResult.Channels[0].ChannelID != created.ID || testResult.Channels[0].ChannelName != "运维通道" {
		t.Fatalf("channel test result mismatch: %s", raw)
	}
	assertNoNeedles(t, "channel test response", string(raw), []string{chanPath, "secret-path-token", chanQuery, chanSecret})
	if envRec.count() != 1 || chanRec.count() != 1 {
		t.Fatalf("channel test reached wrong webhook: env=%d chan=%d", envRec.count(), chanRec.count())
	}
	req := chanRec.snapshot()[0]
	if req.Path != chanPath+"?token="+chanQuery || req.Header.Get("X-Vantage-Event") != testResult.EventID ||
		req.Header.Get("X-Vantage-Signature") != expectedWebhookSignature(chanSecret, req) {
		t.Fatalf("channel test request mismatch: path=%q event=%q", req.Path, req.Header.Get("X-Vantage-Event"))
	}

	// PUT edit: rename + disable; URL and secret stay unchanged.
	status, raw = app.do(t, admin, http.MethodPut, "/api/alerts/channels/"+created.ID, `{"name":"值班通道","enabled":false}`, true)
	if status != http.StatusOK {
		t.Fatalf("PUT channel = %d body=%s", status, raw)
	}
	var edited ChannelConfigView
	if err := json.Unmarshal(raw, &edited); err != nil || edited.Name != "值班通道" || edited.Enabled || !edited.SecretConfigured || edited.URL != chanSrv.URL+"/…" {
		t.Fatalf("PUT channel result mismatch: %s", raw)
	}
	// PATCH rotate the secret; blank URL keeps the stored one.
	rotatedSecret := "rotated-signing-secret"
	status, raw = app.do(t, admin, http.MethodPatch, "/api/alerts/channels/"+created.ID, fmt.Sprintf(`{"secret":%q,"url":""}`, rotatedSecret), true)
	if status != http.StatusOK {
		t.Fatalf("PATCH secret = %d body=%s", status, raw)
	}
	assertNoNeedles(t, "PATCH secret response", string(raw), []string{rotatedSecret, chanPath, chanQuery})
	status, _ = app.do(t, admin, http.MethodPost, "/api/alerts/channels/"+created.ID+"/test", `{}`, true)
	if status != http.StatusOK {
		t.Fatalf("test after secret rotation = %d", status)
	}
	req = chanRec.snapshot()[1]
	if req.Path != chanPath+"?token="+chanQuery || req.Header.Get("X-Vantage-Signature") != expectedWebhookSignature(rotatedSecret, req) {
		t.Fatalf("rotated secret request mismatch: path=%q", req.Path)
	}
	// PATCH URL + blank secret: URL changes, rotated secret is kept.
	rotatedPath := "/hooks/secret-rotated-path"
	rotatedQuery := "rotated-query"
	status, raw = app.do(t, admin, http.MethodPatch, "/api/alerts/channels/"+created.ID, fmt.Sprintf(`{"url":%q,"secret":""}`, chanSrv.URL+rotatedPath+"?token="+rotatedQuery), true)
	if status != http.StatusOK {
		t.Fatalf("PATCH URL = %d body=%s", status, raw)
	}
	assertNoNeedles(t, "PATCH URL response", string(raw), []string{rotatedPath, rotatedQuery, rotatedSecret})
	status, _ = app.do(t, admin, http.MethodPost, "/api/alerts/channels/"+created.ID+"/test", `{}`, true)
	if status != http.StatusOK {
		t.Fatalf("test after URL update = %d", status)
	}
	req = chanRec.snapshot()[2]
	if req.Path != rotatedPath+"?token="+rotatedQuery || req.Header.Get("X-Vantage-Signature") != expectedWebhookSignature(rotatedSecret, req) {
		t.Fatalf("updated URL request mismatch: path=%q", req.Path)
	}
	// Explicit clearSecret: signing header disappears.
	status, raw = app.do(t, admin, http.MethodPatch, "/api/alerts/channels/"+created.ID, `{"clearSecret":true}`, true)
	if status != http.StatusOK {
		t.Fatalf("PATCH clearSecret = %d body=%s", status, raw)
	}
	if err := json.Unmarshal(raw, &edited); err != nil || edited.SecretConfigured {
		t.Fatalf("clearSecret response mismatch: %s", raw)
	}
	status, _ = app.do(t, admin, http.MethodPost, "/api/alerts/channels/"+created.ID+"/test", `{}`, true)
	if status != http.StatusOK {
		t.Fatalf("test after clearSecret = %d", status)
	}
	if sig := chanRec.snapshot()[3].Header.Get("X-Vantage-Signature"); sig != "" {
		t.Fatalf("cleared secret still signed: %q", sig)
	}
	// clearSecret together with a new secret is rejected.
	status, raw = app.do(t, admin, http.MethodPatch, "/api/alerts/channels/"+created.ID, `{"clearSecret":true,"secret":"new-secret-value"}`, true)
	if status != http.StatusBadRequest || !strings.Contains(string(raw), "ALERTS_CHANNEL_VALIDATION") {
		t.Fatalf("clearSecret+secret = %d body=%s", status, raw)
	}
	assertNoNeedles(t, "clearSecret conflict response", string(raw), []string{"new-secret-value"})
	// The env channel and unknown channels are protected.
	status, raw = app.do(t, admin, http.MethodPut, "/api/alerts/channels/env", `{"name":"x"}`, true)
	if status != http.StatusConflict || !strings.Contains(string(raw), "ALERTS_CHANNEL_READONLY") {
		t.Fatalf("PUT env channel = %d body=%s", status, raw)
	}
	status, raw = app.do(t, admin, http.MethodDelete, "/api/alerts/channels/env", "", true)
	if status != http.StatusConflict || !strings.Contains(string(raw), "ALERTS_CHANNEL_READONLY") {
		t.Fatalf("DELETE env channel = %d body=%s", status, raw)
	}
	status, raw = app.do(t, admin, http.MethodPost, "/api/alerts/channels/ch_ffffffffffffffff/test", `{}`, true)
	if status != http.StatusNotFound || !strings.Contains(string(raw), "ALERTS_CHANNEL_NOT_FOUND") {
		t.Fatalf("test unknown channel = %d body=%s", status, raw)
	}
	status, _ = app.do(t, admin, http.MethodDelete, "/api/alerts/channels/ch_ffffffffffffffff", "", true)
	if status != http.StatusNotFound {
		t.Fatalf("DELETE unknown channel = %d, want 404", status)
	}

	// Re-enable the edited channel, then legacy POST /api/alerts/test fans out to env + it.
	status, raw = app.do(t, admin, http.MethodPatch, "/api/alerts/channels/"+created.ID, `{"enabled":true}`, true)
	if status != http.StatusOK {
		t.Fatalf("PATCH enable = %d body=%s", status, raw)
	}
	beforeEnv, beforeChan := envRec.count(), chanRec.count()
	status, raw = app.do(t, admin, http.MethodPost, "/api/alerts/test", `{}`, true)
	if status != http.StatusOK {
		t.Fatalf("POST alerts/test = %d body=%s", status, raw)
	}
	testResult = TestResult{}
	if err := json.Unmarshal(raw, &testResult); err != nil || !testResult.Delivered || len(testResult.Channels) != 2 {
		t.Fatalf("legacy test fan-out mismatch: %s", raw)
	}
	if envRec.count() != beforeEnv+1 || chanRec.count() != beforeChan+1 {
		t.Fatalf("legacy test fan-out counts env=%d chan=%d", envRec.count(), chanRec.count())
	}
	// Status exposes channels + targets without secrets.
	status, raw = app.do(t, admin, http.MethodGet, "/api/alerts/status", "", false)
	if status != http.StatusOK {
		t.Fatalf("GET status = %d body=%s", status, raw)
	}
	var view StatusView
	if err := json.Unmarshal(raw, &view); err != nil || len(view.Channels) != 2 || len(view.RecentDeliveries) == 0 || len(view.RecentDeliveries[0].Targets) != 2 {
		t.Fatalf("status channels/targets mismatch: %s", raw)
	}
	assertNoNeedles(t, "status response", string(raw), []string{envPath, envQuery, envSecret, chanPath, chanQuery, chanSecret, rotatedPath, rotatedQuery, rotatedSecret})

	// Delete the configured channel.
	status, raw = app.do(t, admin, http.MethodDelete, "/api/alerts/channels/"+created.ID, "", true)
	if status != http.StatusOK {
		t.Fatalf("DELETE channel = %d body=%s", status, raw)
	}
	status, raw = app.do(t, admin, http.MethodGet, "/api/alerts/channels", "", false)
	if status != http.StatusOK {
		t.Fatalf("GET channels after delete = %d body=%s", status, raw)
	}
	if err := json.Unmarshal(raw, &list); err != nil || len(list.Channels) != 1 || list.Channels[0].ID != EnvChannelID {
		t.Fatalf("channels after delete mismatch: %s", raw)
	}

	// Audit trail records channel actions with redacted URLs only.
	rows, err := app.server.Store.DB().Query(`SELECT action, target, COALESCE(detail,''), result FROM audit_log ORDER BY id`)
	if err != nil {
		t.Fatalf("query audit_log: %v", err)
	}
	actions := map[string]bool{}
	var auditText strings.Builder
	for rows.Next() {
		var action, target, detail, result string
		if err := rows.Scan(&action, &target, &detail, &result); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		actions[action] = true
		auditText.WriteString(action + "|" + target + "|" + detail + "|" + result + "\n")
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		t.Fatal(err)
	}
	rows.Close()
	for _, action := range []string{"alerts.channel.create", "alerts.channel.update", "alerts.channel.delete", "alerts.channel.test", "alerts.test"} {
		if !actions[action] {
			t.Errorf("audit_log missing action %q; got %v", action, actions)
		}
	}
	needles := []string{envPath, envQuery, envSecret, chanPath, chanQuery, chanSecret, rotatedPath, rotatedQuery, rotatedSecret}
	assertNoNeedles(t, "audit_log", auditText.String(), needles)
	if !strings.Contains(auditText.String(), "新建通道 运维通道（"+chanSrv.URL+"/…，已启用）") {
		t.Errorf("audit detail should include redacted URL: %s", auditText.String())
	}

	// Verify DB files + logs never contained the plaintext URL paths, query tokens or secrets.
	assertDBFilesExclude(t, app.server.Store.DB(), app.server.Config.DBPath, needles)
	logMu.Lock()
	logText := logBuf.String()
	logMu.Unlock()
	assertNoNeedles(t, "server logs", logText, needles)
}

func TestAlertsHTTPChannelsNoDataKeyAndDynamicWorker(t *testing.T) {
	// No data key: channel writes rejected with a clear 503, env channel absent, no worker.
	app := startAlertsApp(t, map[string]string{"ALERT_GUARD_SOCKET": "off"})
	admin := app.login(t, "admin", "admin")
	status, raw := app.do(t, admin, http.MethodGet, "/api/alerts/channels", "", false)
	if status != http.StatusOK {
		t.Fatalf("GET channels without data key = %d body=%s", status, raw)
	}
	var list ChannelListView
	if err := json.Unmarshal(raw, &list); err != nil || list.EncryptionAvailable || list.EnvConfigured || len(list.Channels) != 0 {
		t.Fatalf("keyless channel list mismatch: %s", raw)
	}
	status, raw = app.do(t, admin, http.MethodPost, "/api/alerts/channels", `{"name":"x","url":"https://hooks.example.test/secret-nokey-path"}`, true)
	if status != http.StatusServiceUnavailable {
		t.Fatalf("keyless create = %d body=%s, want 503", status, raw)
	}
	var envelope errorEnvelope
	if err := json.Unmarshal(raw, &envelope); err != nil || envelope.Error.Code != "ALERTS_ENCRYPTION_UNAVAILABLE" || !strings.Contains(envelope.Error.Message, "VANTAGE_DATA_KEY") {
		t.Fatalf("keyless create error mismatch: %s", raw)
	}
	assertNoNeedles(t, "keyless create error", string(raw), []string{"secret-nokey-path", "hooks.example.test"})
	if status, raw = app.do(t, admin, http.MethodPost, "/api/alerts/test", `{}`, true); status != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured POST test = %d body=%s, want 503", status, raw)
	}
	status, raw = app.do(t, admin, http.MethodGet, "/api/alerts/status", "", false)
	if status != http.StatusOK {
		t.Fatalf("GET status = %d body=%s", status, raw)
	}
	var view StatusView
	time.Sleep(150 * time.Millisecond)
	status, raw = app.do(t, admin, http.MethodGet, "/api/alerts/status", "", false)
	if status != http.StatusOK || json.Unmarshal(raw, &view) != nil || view.Enabled || view.WorkerRunning {
		t.Fatalf("keyless worker must stay idle: %s", raw)
	}

	// With a data key but no env channel: the worker starts when a channel is
	// added at runtime and stops when the last channel is disabled/deleted.
	recorder := &webhookRecorder{}
	server := httptest.NewServer(recorder.handler())
	defer server.Close()
	app2 := startAlertsApp(t, map[string]string{
		"VANTAGE_DATA_KEY":     testChannelKeyHex,
		"ALERT_GUARD_SOCKET":   "off",
		"ALERT_MEMORY_PERCENT": "100",
		"ALERT_DISK_PERCENT":   "100",
		"ALERT_TEMP_C":         "200",
	})
	admin2 := app2.login(t, "admin", "admin")
	status, raw = app2.do(t, admin2, http.MethodGet, "/api/alerts/status", "", false)
	if status != http.StatusOK || json.Unmarshal(raw, &view) != nil || view.Enabled || view.WorkerRunning {
		t.Fatalf("initial channel-less status mismatch: %s", raw)
	}
	status, raw = app2.do(t, admin2, http.MethodPost, "/api/alerts/channels", fmt.Sprintf(`{"name":"动态通道","url":%q}`, server.URL+"/dynamic/secret-dynamic-path"), true)
	if status != http.StatusCreated {
		t.Fatalf("create dynamic channel = %d body=%s", status, raw)
	}
	var created ChannelConfigView
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatalf("decode created channel: %v", err)
	}
	waitFor(t, 4*time.Second, func() bool {
		status, err := app2.module.Service().Status(context.Background())
		return err == nil && status.WorkerRunning && status.Enabled
	})
	status, raw = app2.do(t, admin2, http.MethodPatch, "/api/alerts/channels/"+created.ID, `{"enabled":false}`, true)
	if status != http.StatusOK {
		t.Fatalf("disable dynamic channel = %d body=%s", status, raw)
	}
	waitFor(t, 4*time.Second, func() bool {
		status, err := app2.module.Service().Status(context.Background())
		return err == nil && !status.WorkerRunning && !status.Enabled
	})
	status, raw = app2.do(t, admin2, http.MethodPatch, "/api/alerts/channels/"+created.ID, `{"enabled":true}`, true)
	if status != http.StatusOK {
		t.Fatalf("re-enable dynamic channel = %d body=%s", status, raw)
	}
	waitFor(t, 4*time.Second, func() bool {
		status, err := app2.module.Service().Status(context.Background())
		return err == nil && status.WorkerRunning && status.Enabled
	})
	status, raw = app2.do(t, admin2, http.MethodDelete, "/api/alerts/channels/"+created.ID, "", true)
	if status != http.StatusOK {
		t.Fatalf("delete dynamic channel = %d body=%s", status, raw)
	}
	waitFor(t, 4*time.Second, func() bool {
		status, err := app2.module.Service().Status(context.Background())
		return err == nil && !status.WorkerRunning && !status.Enabled
	})
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
