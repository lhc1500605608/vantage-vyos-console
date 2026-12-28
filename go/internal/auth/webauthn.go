package auth

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"vantage/internal/config"
	"vantage/internal/model"
	"vantage/internal/store"
)

const (
	WebAuthnChallengeTTLMs     = 5 * 60_000
	WebAuthnMaxChallenges      = 5000
	WebAuthnMaxCredentials     = 10
	WebAuthnStepUpTokenTTLMs   = 2 * 60_000
	defaultCredentialName      = "通行密钥"
	WebAuthnActionPurposeApply = "changes.apply"
)

type webAuthnChallengeEntry struct {
	challengeID  string
	challenge    string
	session      webauthn.SessionData
	userID       *int64
	purpose      string // register | login | step-up
	expiresAt    int64
	mfaTokenHash string
	name         string
}

type credentialRow struct {
	ID             string
	UserID         int64
	PublicKey      string
	Counter        int64
	TransportsJSON sql.NullString
	Name           string
	DeviceType     sql.NullString
	BackedUp       int
	CreatedAt      int64
	LastUsedAt     sql.NullInt64
}

type webauthnUser struct {
	id          []byte
	name        string
	displayName string
	creds       []webauthn.Credential
}

func (u *webauthnUser) WebAuthnID() []byte                         { return u.id }
func (u *webauthnUser) WebAuthnName() string                       { return u.name }
func (u *webauthnUser) WebAuthnDisplayName() string                { return u.displayName }
func (u *webauthnUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// WebAuthnService implements passkeys for local users. Only public keys and counters are stored;
// challenges live in a bounded in-memory map, expire after five minutes and are single-use.
type WebAuthnService struct {
	db                 *sql.DB
	recovery           *RecoveryService
	policy             model.MfaPolicy
	enabled            bool
	wa                 *webauthn.WebAuthn
	mu                 sync.Mutex
	challenges         map[string]*webAuthnChallengeEntry
	order              []string
	registrationByUser map[int64]string
	loginByTokenHash   map[string]string
	stepUpByUser       map[int64]string
}

func NewWebAuthn(st *store.Store, cfg *config.Config) (*WebAuthnService, error) {
	svc := &WebAuthnService{
		db:                 st.DB(),
		recovery:           NewRecoveryService(st.DB()),
		policy:             cfg.MfaPolicy,
		enabled:            cfg.WebAuthn.Enabled,
		challenges:         map[string]*webAuthnChallengeEntry{},
		registrationByUser: map[int64]string{},
		loginByTokenHash:   map[string]string{},
		stepUpByUser:       map[int64]string{},
	}
	if !cfg.WebAuthn.Enabled {
		return svc, nil
	}
	timeout := time.Duration(cfg.WebAuthn.TimeoutMs) * time.Millisecond
	wa, err := webauthn.New(&webauthn.Config{
		RPID:                  cfg.WebAuthn.RPID,
		RPDisplayName:         cfg.WebAuthn.RPName,
		RPOrigins:             append([]string{}, cfg.WebAuthn.Origins...),
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationPreferred,
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: false, Timeout: timeout, TimeoutUVD: timeout},
			Registration: webauthn.TimeoutConfig{Enforce: false, Timeout: timeout, TimeoutUVD: timeout},
		},
		ExtensionsUnsolicitedOutputPolicy: protocol.UnsolicitedOutputPolicyIgnore,
	})
	if err != nil {
		return nil, err
	}
	svc.wa = wa
	return svc, nil
}

func (w *WebAuthnService) Available() bool { return w.enabled && w.wa != nil }

func webauthnUnavailable() error {
	return model.NewAppError(503, "WEBAUTHN_UNAVAILABLE", "通行密钥功能当前不可用，请使用其他验证方式或联系管理员。")
}
func webauthnRegistrationFailed() error {
	return model.NewAppError(400, "WEBAUTHN_VERIFICATION_FAILED", "通行密钥注册验证失败，请重试。")
}
func webauthnLoginFailed() error {
	return model.NewAppError(401, "WEBAUTHN_LOGIN_FAILED", "通行密钥验证失败，请重试或使用其他验证方式。")
}
func webauthnStepUpFailed() error {
	return model.NewAppError(401, "WEBAUTHN_STEP_UP_FAILED", "通行密钥验证失败或已过期，请重新验证。")
}
func credentialNotFound() error {
	return model.NewAppError(404, "WEBAUTHN_CREDENTIAL_NOT_FOUND", "通行密钥不存在。")
}
func credentialLimitReached() error {
	return model.NewAppError(409, "WEBAUTHN_CREDENTIAL_LIMIT", "每个账号最多只能绑定 "+itoa(WebAuthnMaxCredentials)+" 个通行密钥。")
}
func invalidCredentialName() error {
	return model.NewAppError(400, "VALIDATION_ERROR", "通行密钥名称需要 1–40 个字符，且不能包含控制字符。")
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// sanitizeRegistrationName normalizes names up to 40 characters, falling back to the default label.
func sanitizeRegistrationName(rawName *string) (string, error) {
	if rawName == nil {
		return defaultCredentialName, nil
	}
	cleaned := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, *rawName)
	cleaned = strings.TrimSpace(cleaned)
	runes := []rune(cleaned)
	if len(runes) > 40 {
		runes = runes[:40]
	}
	cleaned = strings.TrimSpace(string(runes))
	if cleaned == "" {
		return defaultCredentialName, nil
	}
	return cleaned, nil
}

func validateCredentialName(rawName string) (string, error) {
	if hasControlChars(rawName) {
		return "", invalidCredentialName()
	}
	trimmed := strings.TrimSpace(rawName)
	n := utf8.RuneCountInString(trimmed)
	if n < 1 || n > 40 {
		return "", invalidCredentialName()
	}
	return trimmed, nil
}

func parseTransports(raw sql.NullString) []string {
	out := []string{}
	if !raw.Valid || raw.String == "" {
		return out
	}
	var parsed []any
	if err := json.Unmarshal([]byte(raw.String), &parsed); err != nil {
		return out
	}
	for _, item := range parsed {
		s, ok := item.(string)
		if !ok || len(s) == 0 || len(s) > 32 {
			continue
		}
		out = append(out, s)
		if len(out) >= 8 {
			break
		}
	}
	return out
}

func metadataFromCredential(row credentialRow) model.WebAuthnCredentialMetadata {
	m := model.WebAuthnCredentialMetadata{
		ID:         row.ID,
		Name:       row.Name,
		CreatedAt:  row.CreatedAt,
		BackedUp:   row.BackedUp == 1,
		Transports: parseTransports(row.TransportsJSON),
	}
	if row.LastUsedAt.Valid {
		v := row.LastUsedAt.Int64
		m.LastUsedAt = &v
	}
	if row.DeviceType.Valid {
		v := row.DeviceType.String
		m.DeviceType = &v
	}
	return m
}

const credentialColumns = `id, user_id, public_key, counter, transports_json, name, device_type, backed_up, created_at, last_used_at`

func scanCredentialRow(scanner interface{ Scan(...any) error }) (credentialRow, error) {
	var r credentialRow
	err := scanner.Scan(&r.ID, &r.UserID, &r.PublicKey, &r.Counter, &r.TransportsJSON, &r.Name, &r.DeviceType, &r.BackedUp, &r.CreatedAt, &r.LastUsedAt)
	return r, err
}

func (w *WebAuthnService) listRows(userID int64) ([]credentialRow, error) {
	rows, err := w.db.Query("SELECT "+credentialColumns+" FROM webauthn_credentials WHERE user_id = ? ORDER BY created_at ASC, id ASC", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []credentialRow{}
	for rows.Next() {
		r, err := scanCredentialRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (w *WebAuthnService) credentialByID(id string) (*credentialRow, error) {
	r, err := scanCredentialRow(w.db.QueryRow("SELECT "+credentialColumns+" FROM webauthn_credentials WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (w *WebAuthnService) List(userID int64) ([]model.WebAuthnCredentialMetadata, error) {
	rows, err := w.listRows(userID)
	if err != nil {
		return nil, err
	}
	out := make([]model.WebAuthnCredentialMetadata, 0, len(rows))
	for _, row := range rows {
		out = append(out, metadataFromCredential(row))
	}
	return out, nil
}

func descriptorsFromRows(rows []credentialRow) []protocol.CredentialDescriptor {
	out := make([]protocol.CredentialDescriptor, 0, len(rows))
	for _, row := range rows {
		id, err := base64.RawURLEncoding.DecodeString(row.ID)
		if err != nil {
			continue
		}
		desc := protocol.CredentialDescriptor{Type: protocol.PublicKeyCredentialType, CredentialID: id}
		for _, t := range parseTransports(row.TransportsJSON) {
			desc.Transport = append(desc.Transport, protocol.AuthenticatorTransport(t))
		}
		out = append(out, desc)
	}
	return out
}

func libraryCredentials(rows []credentialRow) []webauthn.Credential {
	out := make([]webauthn.Credential, 0, len(rows))
	for _, row := range rows {
		id, err := base64.RawURLEncoding.DecodeString(row.ID)
		if err != nil {
			continue
		}
		pub, err := base64.RawURLEncoding.DecodeString(row.PublicKey)
		if err != nil {
			continue
		}
		cred := webauthn.Credential{
			ID:        id,
			PublicKey: pub,
			Authenticator: webauthn.Authenticator{
				SignCount: uint32(row.Counter),
			},
		}
		for _, t := range parseTransports(row.TransportsJSON) {
			cred.Transport = append(cred.Transport, protocol.AuthenticatorTransport(t))
		}
		out = append(out, cred)
	}
	return out
}

func (w *WebAuthnService) loadUserAdapter(userID int64) (*webauthnUser, []credentialRow, error) {
	var username, displayName string
	err := w.db.QueryRow("SELECT username, display_name FROM users WHERE id = ?", userID).Scan(&username, &displayName)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	rows, err := w.listRows(userID)
	if err != nil {
		return nil, nil, err
	}
	u := &webauthnUser{
		id:          []byte("vantage-user:" + strconv.FormatInt(userID, 10)),
		name:        username,
		displayName: displayName,
		creds:       libraryCredentials(rows),
	}
	return u, rows, nil
}

// ── challenge store ────────────────────────────────────────────────────────

func (w *WebAuthnService) removeChallengeLocked(challengeID string) {
	entry := w.challenges[challengeID]
	if entry == nil {
		return
	}
	delete(w.challenges, challengeID)
	for i, id := range w.order {
		if id == challengeID {
			w.order = append(w.order[:i], w.order[i+1:]...)
			break
		}
	}
	if entry.purpose == "register" && entry.userID != nil && w.registrationByUser[*entry.userID] == challengeID {
		delete(w.registrationByUser, *entry.userID)
	}
	if entry.mfaTokenHash != "" && w.loginByTokenHash[entry.mfaTokenHash] == challengeID {
		delete(w.loginByTokenHash, entry.mfaTokenHash)
	}
	if entry.purpose == "step-up" && entry.userID != nil && w.stepUpByUser[*entry.userID] == challengeID {
		delete(w.stepUpByUser, *entry.userID)
	}
}

func (w *WebAuthnService) cleanupChallengesLocked(now int64) {
	for id, entry := range w.challenges {
		if entry.expiresAt <= now {
			w.removeChallengeLocked(id)
		}
	}
}

// Cleanup drops expired in-memory challenges and expired action tokens.
func (w *WebAuthnService) Cleanup(now int64) error {
	w.mu.Lock()
	w.cleanupChallengesLocked(now)
	w.mu.Unlock()
	_, err := w.db.Exec("DELETE FROM webauthn_action_tokens WHERE expires_at <= ?", now)
	return err
}

func (w *WebAuthnService) storeChallenge(entry *webAuthnChallengeEntry, now int64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.cleanupChallengesLocked(now)
	if entry.purpose == "register" && entry.userID != nil {
		if previous, ok := w.registrationByUser[*entry.userID]; ok {
			w.removeChallengeLocked(previous)
		}
	}
	if entry.purpose == "step-up" && entry.userID != nil {
		if previous, ok := w.stepUpByUser[*entry.userID]; ok {
			w.removeChallengeLocked(previous)
		}
	}
	if entry.mfaTokenHash != "" {
		if previous, ok := w.loginByTokenHash[entry.mfaTokenHash]; ok {
			w.removeChallengeLocked(previous)
		}
	}
	for len(w.challenges) >= WebAuthnMaxChallenges && len(w.order) > 0 {
		w.removeChallengeLocked(w.order[0])
	}
	w.challenges[entry.challengeID] = entry
	w.order = append(w.order, entry.challengeID)
	if entry.purpose == "register" && entry.userID != nil {
		w.registrationByUser[*entry.userID] = entry.challengeID
	}
	if entry.purpose == "step-up" && entry.userID != nil {
		w.stepUpByUser[*entry.userID] = entry.challengeID
	}
	if entry.mfaTokenHash != "" {
		w.loginByTokenHash[entry.mfaTokenHash] = entry.challengeID
	}
}

func (w *WebAuthnService) takeRegistrationChallenge(userID int64, now int64) *webAuthnChallengeEntry {
	w.mu.Lock()
	defer w.mu.Unlock()
	id, ok := w.registrationByUser[userID]
	if !ok {
		return nil
	}
	entry := w.challenges[id]
	w.removeChallengeLocked(id)
	if entry == nil || entry.purpose != "register" || entry.expiresAt <= now {
		return nil
	}
	return entry
}

func (w *WebAuthnService) takeLoginChallenge(challengeID string, now int64) *webAuthnChallengeEntry {
	w.mu.Lock()
	defer w.mu.Unlock()
	entry := w.challenges[challengeID]
	if entry == nil || entry.purpose != "login" {
		return nil
	}
	w.removeChallengeLocked(challengeID)
	if entry.expiresAt <= now {
		return nil
	}
	return entry
}

func (w *WebAuthnService) takeStepUpChallenge(userID int64, challengeID string, now int64) *webAuthnChallengeEntry {
	w.mu.Lock()
	defer w.mu.Unlock()
	entry := w.challenges[challengeID]
	if entry == nil || entry.purpose != "step-up" || entry.userID == nil || *entry.userID != userID {
		return nil
	}
	w.removeChallengeLocked(challengeID)
	if entry.expiresAt <= now {
		return nil
	}
	return entry
}

// RecordMfaChallengeFailure increments the bounded per-challenge failure accounting for a
// password-stage challenge used by the passkey second-factor flow.
func (w *WebAuthnService) RecordMfaChallengeFailure(tokenHash string) (int, error) {
	if _, err := w.db.Exec("UPDATE mfa_challenges SET attempts = attempts + 1 WHERE token_hash = ?", tokenHash); err != nil {
		return MfaMaxChallengeAttempts, err
	}
	var attempts int
	err := w.db.QueryRow("SELECT attempts FROM mfa_challenges WHERE token_hash = ?", tokenHash).Scan(&attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return MfaMaxChallengeAttempts, nil
	}
	if err != nil {
		return MfaMaxChallengeAttempts, err
	}
	if attempts >= MfaMaxChallengeAttempts {
		_, _ = w.db.Exec("DELETE FROM mfa_challenges WHERE token_hash = ?", tokenHash)
	}
	return attempts, nil
}

// ClearUserChallenges drops pending registration, login and step-up challenges for a user.
func (w *WebAuthnService) ClearUserChallenges(userID int64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for id, entry := range w.challenges {
		if entry.userID != nil && *entry.userID == userID {
			w.removeChallengeLocked(id)
		}
	}
}

// ── registration ───────────────────────────────────────────────────────────

// BeginRegistration returns the PublicKeyCredentialCreationOptionsJSON expected by @simplewebauthn/browser.
func (w *WebAuthnService) BeginRegistration(userID int64, rawName *string) (json.RawMessage, error) {
	if !w.Available() {
		return nil, webauthnUnavailable()
	}
	name, err := sanitizeRegistrationName(rawName)
	if err != nil {
		return nil, err
	}
	user, rows, err := w.loadUserAdapter(userID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, model.NewAppError(404, "USER_NOT_FOUND", "用户不存在。")
	}
	if len(rows) >= WebAuthnMaxCredentials {
		return nil, credentialLimitReached()
	}
	creation, session, err := w.wa.BeginRegistration(
		user,
		webauthn.WithExtensions(webauthn.WithExtensionCredProps()),
		webauthn.WithExclusions(descriptorsFromRows(rows)),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationPreferred,
		}),
	)
	if err != nil {
		return nil, webauthnRegistrationFailed()
	}
	now := time.Now().UnixMilli()
	challengeID, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	uid := userID
	w.storeChallenge(&webAuthnChallengeEntry{
		challengeID: challengeID,
		challenge:   session.Challenge,
		session:     *session,
		userID:      &uid,
		purpose:     "register",
		expiresAt:   now + WebAuthnChallengeTTLMs,
		name:        name,
	}, now)
	raw, err := json.Marshal(creation.Response)
	if err != nil {
		return nil, err
	}
	return ensureJSONEmptyArray(raw, "excludeCredentials"), nil
}

// ensureJSONEmptyArray preserves Node's PublicKeyCredential*OptionsJSON contract: the credential
// list is always present as [] even when empty (go-webauthn tags it omitempty).
func ensureJSONEmptyArray(raw []byte, key string) json.RawMessage {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return raw
	}
	if _, present := obj[key]; !present {
		obj[key] = json.RawMessage("[]")
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return raw
	}
	return out
}

// FinishRegistration verifies an attestation response and stores the credential. The challenge is
// consumed whether or not verification succeeds.
func (w *WebAuthnService) FinishRegistration(userID int64, responseInput json.RawMessage, rawName *string, now int64) (model.WebAuthnRegistrationResult, error) {
	out := model.WebAuthnRegistrationResult{}
	if !w.Available() {
		return out, webauthnUnavailable()
	}
	entry := w.takeRegistrationChallenge(userID, now)
	if entry == nil {
		return out, webauthnRegistrationFailed()
	}
	var enabled, totpEnabled int
	err := w.db.QueryRow("SELECT enabled, totp_enabled FROM users WHERE id = ?", userID).Scan(&enabled, &totpEnabled)
	if errors.Is(err, sql.ErrNoRows) {
		return out, model.NewAppError(404, "USER_NOT_FOUND", "用户不存在。")
	}
	if err != nil {
		return out, err
	}
	_ = enabled
	user, rows, err := w.loadUserAdapter(userID)
	if err != nil {
		return out, err
	}
	if user == nil {
		return out, model.NewAppError(404, "USER_NOT_FOUND", "用户不存在。")
	}
	if len(rows) >= WebAuthnMaxCredentials {
		return out, credentialLimitReached()
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(responseInput)
	if err != nil {
		return out, webauthnRegistrationFailed()
	}
	credential, err := w.wa.CreateCredential(user, entry.session, parsed)
	if err != nil || credential == nil {
		return out, webauthnRegistrationFailed()
	}
	credentialID := base64.RawURLEncoding.EncodeToString(credential.ID)
	if credentialID == "" || len(credential.PublicKey) == 0 {
		return out, webauthnRegistrationFailed()
	}
	publicKey := base64.RawURLEncoding.EncodeToString(credential.PublicKey)
	transports := []string{}
	for _, t := range credential.Transport {
		s := string(t)
		if len(s) > 0 && len(s) <= 32 {
			transports = append(transports, s)
		}
		if len(transports) >= 8 {
			break
		}
	}
	transportsJSON, _ := json.Marshal(transports)
	name := entry.name
	if rawName != nil {
		name, err = sanitizeRegistrationName(rawName)
		if err != nil {
			return out, err
		}
	}
	if name == "" {
		name = defaultCredentialName
	}
	counter := int64(credential.Authenticator.SignCount)
	if counter < 0 {
		counter = 0
	}
	backedUp := credential.Flags.BackupState
	deviceType := "singleDevice"
	if backedUp {
		deviceType = "multiDevice"
	}
	createdAt := time.Now().UnixMilli()
	var recoveryCodes []string
	err = store.Tx(w.db, func(tx *sql.Tx) error {
		var freshID int64
		if err := tx.QueryRow("SELECT id FROM users WHERE id = ?", userID).Scan(&freshID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return model.NewAppError(404, "USER_NOT_FOUND", "用户不存在。")
			}
			return err
		}
		var existingID string
		if err := tx.QueryRow("SELECT id FROM webauthn_credentials WHERE id = ?", credentialID).Scan(&existingID); err == nil {
			return model.NewAppError(409, "WEBAUTHN_CREDENTIAL_EXISTS", "该通行密钥已注册，请使用其他通行密钥。")
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var count int64
		if err := tx.QueryRow("SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = ?", userID).Scan(&count); err != nil {
			return err
		}
		if count >= WebAuthnMaxCredentials {
			return credentialLimitReached()
		}
		var freshTotp int
		if err := tx.QueryRow("SELECT totp_enabled FROM users WHERE id = ?", userID).Scan(&freshTotp); err != nil {
			return err
		}
		primaryBefore := freshTotp == 1 || count > 0
		rec := NewRecoveryService(tx)
		recoveryBefore, err := rec.CountRemaining(userID)
		if err != nil {
			return err
		}
		_, err = tx.Exec(
			`INSERT INTO webauthn_credentials(id, user_id, public_key, counter, transports_json, name, device_type, backed_up, created_at, last_used_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
			credentialID, userID, publicKey, counter, string(transportsJSON), name, deviceType, boolToInt(backedUp), createdAt,
		)
		if err != nil {
			if store.IsUniqueConstraint(err) {
				return model.NewAppError(409, "WEBAUTHN_CREDENTIAL_EXISTS", "该通行密钥已注册，请使用其他通行密钥。")
			}
			return err
		}
		if !primaryBefore && recoveryBefore == 0 {
			recoveryCodes, err = rec.ReplaceCodes(userID, createdAt)
			return err
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	row, err := scanCredentialRow(w.db.QueryRow("SELECT "+credentialColumns+" FROM webauthn_credentials WHERE id = ? AND user_id = ?", credentialID, userID))
	if errors.Is(err, sql.ErrNoRows) {
		return out, webauthnRegistrationFailed()
	}
	if err != nil {
		return out, err
	}
	out = model.WebAuthnRegistrationResult{Verified: true, Credential: metadataFromCredential(row), RecoveryCodes: recoveryCodes}
	return out, nil
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

// ── authentication ─────────────────────────────────────────────────────────

// BeginAuthentication starts a discoverable (challengeToken nil) or password-bound passkey ceremony.
func (w *WebAuthnService) BeginAuthentication(challengeToken *string, now int64) (*model.WebAuthnAuthenticationOptionsResult, error) {
	if !w.Available() {
		return nil, webauthnUnavailable()
	}
	challengeID, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	if challengeToken != nil {
		token := *challengeToken
		if len(token) < 20 || len(token) > 256 {
			return nil, mfaInvalidChallenge()
		}
		tokenHash := HashToken(token)
		var userID int64
		var expiresAt int64
		var attempts int
		err := w.db.QueryRow("SELECT user_id, expires_at, attempts FROM mfa_challenges WHERE token_hash = ?", tokenHash).Scan(&userID, &expiresAt, &attempts)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, mfaInvalidChallenge()
		}
		if err != nil {
			return nil, err
		}
		if expiresAt <= now || attempts >= MfaMaxChallengeAttempts {
			_, _ = w.db.Exec("DELETE FROM mfa_challenges WHERE token_hash = ?", tokenHash)
			return nil, mfaInvalidChallenge()
		}
		var enabled int
		err = w.db.QueryRow("SELECT enabled FROM users WHERE id = ?", userID).Scan(&enabled)
		user, rows, loadErr := w.loadUserAdapter(userID)
		if loadErr != nil {
			return nil, loadErr
		}
		if errors.Is(err, sql.ErrNoRows) || user == nil || enabled != 1 || len(rows) == 0 {
			return nil, webauthnLoginFailed()
		}
		assertion, session, err := w.wa.BeginLogin(user, webauthn.WithUserVerification(protocol.VerificationPreferred))
		if err != nil {
			return nil, webauthnLoginFailed()
		}
		uid := userID
		w.storeChallenge(&webAuthnChallengeEntry{
			challengeID:  challengeID,
			challenge:    session.Challenge,
			session:      *session,
			userID:       &uid,
			purpose:      "login",
			expiresAt:    now + WebAuthnChallengeTTLMs,
			mfaTokenHash: tokenHash,
		}, now)
		options, err := json.Marshal(assertion.Response)
		if err != nil {
			return nil, err
		}
		return &model.WebAuthnAuthenticationOptionsResult{ChallengeID: challengeID, Options: ensureJSONEmptyArray(options, "allowCredentials")}, nil
	}
	assertion, session, err := w.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, webauthnLoginFailed()
	}
	w.storeChallenge(&webAuthnChallengeEntry{
		challengeID: challengeID,
		challenge:   session.Challenge,
		session:     *session,
		purpose:     "login",
		expiresAt:   now + WebAuthnChallengeTTLMs,
	}, now)
	options, err := json.Marshal(assertion.Response)
	if err != nil {
		return nil, err
	}
	return &model.WebAuthnAuthenticationOptionsResult{ChallengeID: challengeID, Options: ensureJSONEmptyArray(options, "allowCredentials")}, nil
}

type responseIDOnly struct {
	ID string `json:"id"`
}

func responseCredentialID(responseInput json.RawMessage) string {
	var c responseIDOnly
	if err := json.Unmarshal(responseInput, &c); err != nil {
		return ""
	}
	if len(c.ID) == 0 || len(c.ID) > 1024 {
		return ""
	}
	return c.ID
}

type verifiedAssertion struct {
	newCounter int64
	backedUp   bool
	deviceType string
}

// verifyAssertion checks the assertion signature, challenge, origin, RP ID and user verification.
// It intentionally mirrors @simplewebauthn's checks instead of enforcing go-webauthn's extra
// BackupEligible stability rule, so credentials registered by the Node backend remain usable.
func (w *WebAuthnService) verifyAssertion(entry *webAuthnChallengeEntry, credential *credentialRow, responseInput json.RawMessage) (*verifiedAssertion, error) {
	publicKeyRaw, err := base64.RawURLEncoding.DecodeString(credential.PublicKey)
	if err != nil || len(publicKeyRaw) == 0 {
		return nil, errInvalidToken
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(responseInput)
	if err != nil {
		return nil, err
	}
	appID, err := parsed.GetAppID(protocol.SessionExtensions{}, "")
	if err != nil {
		return nil, err
	}
	verifyUser := true
	if err := parsed.Verify(
		entry.session.Challenge,
		w.wa.Config.RPID,
		appID,
		w.wa.Config.RPOrigins,
		nil, nil,
		w.wa.Config.RPTopOriginVerificationMode,
		false,
		verifyUser,
		true,
		publicKeyRaw,
		w.wa.Config.Signature,
	); err != nil {
		return nil, err
	}
	newCounter := int64(parsed.Response.AuthenticatorData.Counter)
	flags := parsed.Response.AuthenticatorData.Flags
	backedUp := flags.HasBackupState()
	deviceType := "singleDevice"
	if backedUp {
		deviceType = "multiDevice"
	}
	return &verifiedAssertion{newCounter: newCounter, backedUp: backedUp, deviceType: deviceType}, nil
}

// FinishAuthentication verifies a passkey assertion and returns the authenticated session user.
func (w *WebAuthnService) FinishAuthentication(challengeID string, responseInput json.RawMessage, now int64) (*model.SessionUser, error) {
	if !w.Available() {
		return nil, webauthnUnavailable()
	}
	entry := w.takeLoginChallenge(challengeID, now)
	if entry == nil {
		return nil, webauthnLoginFailed()
	}
	failureTokenHash := entry.mfaTokenHash
	sessionUser, err := w.finishAuthenticationInner(entry, responseInput, now)
	if err != nil {
		if failureTokenHash != "" {
			_, _ = w.RecordMfaChallengeFailure(failureTokenHash)
		}
		return nil, webauthnLoginFailed()
	}
	return sessionUser, nil
}

func (w *WebAuthnService) validBoundChallenge(tokenHash string, userID int64, now int64) error {
	var uid int64
	var expiresAt int64
	var attempts int
	err := w.db.QueryRow("SELECT user_id, expires_at, attempts FROM mfa_challenges WHERE token_hash = ?", tokenHash).Scan(&uid, &expiresAt, &attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return errInvalidToken
	}
	if err != nil {
		return err
	}
	if uid != userID || expiresAt <= now || attempts >= MfaMaxChallengeAttempts {
		return errInvalidToken
	}
	return nil
}

func (w *WebAuthnService) finishAuthenticationInner(entry *webAuthnChallengeEntry, responseInput json.RawMessage, now int64) (*model.SessionUser, error) {
	if entry.mfaTokenHash != "" {
		if err := w.validBoundChallenge(entry.mfaTokenHash, derefInt64(entry.userID), now); err != nil {
			return nil, err
		}
	}
	responseID := responseCredentialID(responseInput)
	if responseID == "" {
		return nil, errInvalidToken
	}
	credential, err := w.credentialByID(responseID)
	if err != nil || credential == nil {
		return nil, errInvalidToken
	}
	if entry.mfaTokenHash != "" && (entry.userID == nil || *entry.userID != credential.UserID) {
		return nil, errInvalidToken
	}
	var enabled int
	err = w.db.QueryRow("SELECT enabled FROM users WHERE id = ?", credential.UserID).Scan(&enabled)
	if errors.Is(err, sql.ErrNoRows) || enabled != 1 {
		return nil, errInvalidToken
	}
	if err != nil {
		return nil, err
	}
	verified, err := w.verifyAssertion(entry, credential, responseInput)
	if err != nil {
		return nil, err
	}
	oldCounter := credential.Counter
	if verified.newCounter < 0 || (oldCounter > 0 && verified.newCounter <= oldCounter) {
		return nil, errInvalidToken
	}
	var sessionUser *model.SessionUser
	usedAt := time.Now().UnixMilli()
	err = store.Tx(w.db, func(tx *sql.Tx) error {
		var freshEnabled int
		err := tx.QueryRow("SELECT enabled FROM users WHERE id = ?", credential.UserID).Scan(&freshEnabled)
		if errors.Is(err, sql.ErrNoRows) || freshEnabled != 1 {
			return errInvalidToken
		}
		if err != nil {
			return err
		}
		if entry.mfaTokenHash != "" {
			var uid, expiresAt int64
			var attempts int
			err := tx.QueryRow("SELECT user_id, expires_at, attempts FROM mfa_challenges WHERE token_hash = ?", entry.mfaTokenHash).Scan(&uid, &expiresAt, &attempts)
			if errors.Is(err, sql.ErrNoRows) || err != nil {
				return errInvalidToken
			}
			if uid != credential.UserID || expiresAt <= now || attempts >= MfaMaxChallengeAttempts {
				return errInvalidToken
			}
		}
		res, err := tx.Exec(
			`UPDATE webauthn_credentials
			 SET counter = ?, last_used_at = ?, backed_up = ?, device_type = ?
			 WHERE id = ? AND user_id = ? AND counter = ?`,
			verified.newCounter, usedAt, boolToInt(verified.backedUp), verified.deviceType,
			credential.ID, credential.UserID, oldCounter,
		)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return errInvalidToken
		}
		if entry.mfaTokenHash != "" {
			if _, err := tx.Exec("DELETE FROM mfa_challenges WHERE token_hash = ?", entry.mfaTokenHash); err != nil {
				return err
			}
		}
		sessionUser, err = BuildSessionUser(tx, w.policy, credential.UserID)
		if err != nil {
			return err
		}
		if sessionUser == nil || !sessionUser.Enabled {
			return errInvalidToken
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if sessionUser == nil {
		return nil, errInvalidToken
	}
	return sessionUser, nil
}

func derefInt64(v *int64) int64 {
	if v == nil {
		return 0
	}
	return *v
}

// ── step-up ────────────────────────────────────────────────────────────────

// BeginStepUp starts an authenticated high-risk ceremony for the caller's own passkeys.
func (w *WebAuthnService) BeginStepUp(userID int64, now int64) (*model.WebAuthnAuthenticationOptionsResult, error) {
	if !w.Available() {
		return nil, webauthnUnavailable()
	}
	var enabled, totpEnabled int
	err := w.db.QueryRow("SELECT enabled, totp_enabled FROM users WHERE id = ?", userID).Scan(&enabled, &totpEnabled)
	if errors.Is(err, sql.ErrNoRows) || enabled != 1 {
		return nil, model.NewAppError(401, "UNAUTHENTICATED", "请先登录控制台。")
	}
	if err != nil {
		return nil, err
	}
	rows, err := w.listRows(userID)
	if err != nil {
		return nil, err
	}
	totp := totpEnabled == 1
	facts, err := LoadUserMfaFacts(w.db, userID, &totp)
	if err != nil {
		return nil, err
	}
	if !facts.MfaEnabled || len(rows) == 0 {
		return nil, model.NewAppError(409, "MFA_NOT_ENABLED", "当前账号尚未绑定通行密钥，无法使用通行密钥完成高风险验证。")
	}
	user, _, err := w.loadUserAdapter(userID)
	if err != nil || user == nil {
		if err != nil {
			return nil, err
		}
		return nil, model.NewAppError(401, "UNAUTHENTICATED", "请先登录控制台。")
	}
	assertion, session, err := w.wa.BeginLogin(user, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, webauthnUnavailable()
	}
	challengeID, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	uid := userID
	w.storeChallenge(&webAuthnChallengeEntry{
		challengeID: challengeID,
		challenge:   session.Challenge,
		session:     *session,
		userID:      &uid,
		purpose:     "step-up",
		expiresAt:   now + WebAuthnChallengeTTLMs,
	}, now)
	options, err := json.Marshal(assertion.Response)
	if err != nil {
		return nil, err
	}
	return &model.WebAuthnAuthenticationOptionsResult{ChallengeID: challengeID, Options: ensureJSONEmptyArray(options, "allowCredentials")}, nil
}

// FinishStepUp verifies an owned passkey assertion and issues a single-use changes.apply action token.
func (w *WebAuthnService) FinishStepUp(userID int64, challengeID string, responseInput json.RawMessage, now int64) (model.WebAuthnStepUpResult, error) {
	out := model.WebAuthnStepUpResult{}
	if !w.Available() {
		return out, webauthnUnavailable()
	}
	entry := w.takeStepUpChallenge(userID, challengeID, now)
	if entry == nil {
		return out, webauthnStepUpFailed()
	}
	result, err := w.finishStepUpInner(userID, entry, responseInput, now)
	if err != nil {
		return out, webauthnStepUpFailed()
	}
	return result, nil
}

func (w *WebAuthnService) finishStepUpInner(userID int64, entry *webAuthnChallengeEntry, responseInput json.RawMessage, now int64) (model.WebAuthnStepUpResult, error) {
	out := model.WebAuthnStepUpResult{}
	responseID := responseCredentialID(responseInput)
	if responseID == "" {
		return out, errInvalidToken
	}
	credential, err := w.credentialByID(responseID)
	if err != nil || credential == nil || credential.UserID != userID {
		return out, errInvalidToken
	}
	var enabled int
	err = w.db.QueryRow("SELECT enabled FROM users WHERE id = ?", userID).Scan(&enabled)
	if errors.Is(err, sql.ErrNoRows) || enabled != 1 {
		return out, errInvalidToken
	}
	if err != nil {
		return out, err
	}
	verified, err := w.verifyAssertion(entry, credential, responseInput)
	if err != nil {
		return out, err
	}
	oldCounter := credential.Counter
	if verified.newCounter < 0 || (oldCounter > 0 && verified.newCounter <= oldCounter) {
		return out, errInvalidToken
	}
	usedAt := time.Now().UnixMilli()
	err = store.Tx(w.db, func(tx *sql.Tx) error {
		var freshEnabled int
		err := tx.QueryRow("SELECT enabled FROM users WHERE id = ?", userID).Scan(&freshEnabled)
		if errors.Is(err, sql.ErrNoRows) || freshEnabled != 1 {
			return errInvalidToken
		}
		if err != nil {
			return err
		}
		res, err := tx.Exec(
			`UPDATE webauthn_credentials
			 SET counter = ?, last_used_at = ?, backed_up = ?, device_type = ?
			 WHERE id = ? AND user_id = ? AND counter = ?`,
			verified.newCounter, usedAt, boolToInt(verified.backedUp), verified.deviceType,
			credential.ID, userID, oldCounter,
		)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return errInvalidToken
		}
		out, err = w.issueActionToken(tx, userID, WebAuthnActionPurposeApply, usedAt)
		return err
	})
	return out, err
}

func (w *WebAuthnService) issueActionToken(q store.TxCapable, userID int64, purpose string, now int64) (model.WebAuthnStepUpResult, error) {
	out := model.WebAuthnStepUpResult{}
	if _, err := q.Exec("DELETE FROM webauthn_action_tokens WHERE expires_at <= ?", now); err != nil {
		return out, err
	}
	token, err := randomToken(32)
	if err != nil {
		return out, err
	}
	expiresAt := now + WebAuthnStepUpTokenTTLMs
	if _, err := q.Exec("INSERT INTO webauthn_action_tokens(token_hash, user_id, purpose, expires_at) VALUES(?, ?, ?, ?)", HashToken(token), userID, purpose, expiresAt); err != nil {
		return out, err
	}
	return model.WebAuthnStepUpResult{PasskeyToken: token, ExpiresAt: expiresAt}, nil
}

// ConsumeActionToken atomically burns a single-use action token bound to user, purpose and expiry.
func (w *WebAuthnService) ConsumeActionToken(token string, userID int64, purpose string, now int64) bool {
	if len(token) < 20 || len(token) > 256 {
		return false
	}
	res, err := w.db.Exec(
		"DELETE FROM webauthn_action_tokens WHERE token_hash = ? AND user_id = ? AND purpose = ? AND expires_at > ?",
		HashToken(token), userID, purpose, now,
	)
	if err != nil {
		return false
	}
	n, _ := res.RowsAffected()
	return n == 1
}

// RenameCredential renames an owned credential.
func (w *WebAuthnService) RenameCredential(userID int64, id string, rawName string) (model.WebAuthnCredentialMetadata, error) {
	out := model.WebAuthnCredentialMetadata{}
	name, err := validateCredentialName(rawName)
	if err != nil {
		return out, err
	}
	res, err := w.db.Exec("UPDATE webauthn_credentials SET name = ? WHERE id = ? AND user_id = ?", name, id, userID)
	if err != nil {
		return out, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return out, credentialNotFound()
	}
	row, err := scanCredentialRow(w.db.QueryRow("SELECT "+credentialColumns+" FROM webauthn_credentials WHERE id = ? AND user_id = ?", id, userID))
	if errors.Is(err, sql.ErrNoRows) {
		return out, credentialNotFound()
	}
	if err != nil {
		return out, err
	}
	return metadataFromCredential(row), nil
}

// RemoveCredential deletes an owned passkey after password re-verification.
func (w *WebAuthnService) RemoveCredential(userID int64, id string, password string) (model.WebAuthnRemoveResult, error) {
	out := model.WebAuthnRemoveResult{}
	var storedHash string
	err := w.db.QueryRow("SELECT password_hash FROM users WHERE id = ?", userID).Scan(&storedHash)
	if errors.Is(err, sql.ErrNoRows) {
		return out, model.NewAppError(404, "USER_NOT_FOUND", "用户不存在。")
	}
	if err != nil {
		return out, err
	}
	if !VerifyPassword(password, storedHash) {
		return out, model.NewAppError(401, "INVALID_CREDENTIALS", "密码不正确。")
	}
	var owned string
	err = w.db.QueryRow("SELECT id FROM webauthn_credentials WHERE id = ? AND user_id = ?", id, userID).Scan(&owned)
	if errors.Is(err, sql.ErrNoRows) {
		return out, credentialNotFound()
	}
	if err != nil {
		return out, err
	}
	mfaEnabled := false
	err = store.Tx(w.db, func(tx *sql.Tx) error {
		res, err := tx.Exec("DELETE FROM webauthn_credentials WHERE id = ? AND user_id = ?", id, userID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return credentialNotFound()
		}
		facts, err := LoadUserMfaFacts(tx, userID, nil)
		if err != nil {
			return err
		}
		mfaEnabled = facts.MfaEnabled
		if !mfaEnabled {
			for _, stmt := range []string{
				"DELETE FROM mfa_recovery_codes WHERE user_id = ?",
				"DELETE FROM mfa_challenges WHERE user_id = ?",
				"DELETE FROM webauthn_action_tokens WHERE user_id = ?",
			} {
				if _, err := tx.Exec(stmt, userID); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	if !mfaEnabled {
		w.ClearUserChallenges(userID)
	}
	return model.WebAuthnRemoveResult{Ok: true, ID: id, MfaEnabled: mfaEnabled}, nil
}
