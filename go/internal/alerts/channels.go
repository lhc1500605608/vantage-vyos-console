package alerts

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"strings"
	"unicode/utf8"

	"vantage/internal/auth"
	"vantage/internal/config"
	"vantage/internal/model"
)

// Channel sources and identifiers. The environment-configured channel
// (ALERT_WEBHOOK_URL/SECRET) is exposed as the read-only "env" channel and is
// delivered alongside every enabled persisted channel.
const (
	ChannelSourceEnv        = "env"
	ChannelSourceConfigured = "configured"
	EnvChannelID            = "env"
	envChannelName          = "环境变量通道"

	channelURLContext    = "vantage.alerts.channel.url.v1"
	channelSecretContext = "vantage.alerts.channel.secret.v1"

	maxChannelNameRunes   = 64
	maxChannelSecretRunes = 1024
	maxStoredChannels     = 16
	channelKeyBytes       = 32
)

// channelRecord is the decrypted in-memory form of a delivery channel. URL and
// Secret never leave the service except as redacted/boolean API views.
type channelRecord struct {
	ID        string
	Name      string
	URL       string
	Secret    string
	Enabled   bool
	CreatedAt int64
	UpdatedAt int64
}

// ChannelConfigView is the admin view of one channel. URL is always redacted
// to scheme://host/… and the signing secret is only reported as configured.
type ChannelConfigView struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Source           string `json:"source"`
	Type             string `json:"type"`
	Scheme           string `json:"scheme"`
	Host             string `json:"host"`
	URL              string `json:"url"`
	HasQuery         bool   `json:"hasQuery"`
	Enabled          bool   `json:"enabled"`
	SecretConfigured bool   `json:"secretConfigured"`
	Editable         bool   `json:"editable"`
	CreatedAt        *int64 `json:"createdAt"`
	UpdatedAt        *int64 `json:"updatedAt"`
}

// ChannelListView is the response of GET /api/alerts/channels.
type ChannelListView struct {
	Channels            []ChannelConfigView `json:"channels"`
	EncryptionAvailable bool                `json:"encryptionAvailable"`
	EnvConfigured       bool                `json:"envConfigured"`
}

// ChannelCreateInput is the POST /api/alerts/channels request body.
type ChannelCreateInput struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	Secret  string `json:"secret"`
	Enabled *bool  `json:"enabled"`
}

// ChannelUpdateInput is the PUT/PATCH /api/alerts/channels/{id} request body.
// Omitted URL or blank URL keeps the stored URL; blank secret keeps the stored
// secret unless ClearSecret is true.
type ChannelUpdateInput struct {
	Name        *string `json:"name"`
	URL         *string `json:"url"`
	Secret      *string `json:"secret"`
	ClearSecret *bool   `json:"clearSecret"`
	Enabled     *bool   `json:"enabled"`
}

func channelErr(status int, code, message string) error {
	return model.NewAppError(status, code, message)
}

func errChannelNotFound() error {
	return channelErr(404, "ALERTS_CHANNEL_NOT_FOUND", "Webhook 通道不存在或已被删除。")
}

func errChannelNameExists() error {
	return channelErr(409, "ALERTS_CHANNEL_NAME_EXISTS", "已存在同名 Webhook 通道。")
}

func errChannelReadOnly(verb string) error {
	return channelErr(409, "ALERTS_CHANNEL_READONLY", "环境变量配置的通道为只读，无法"+verb+"。")
}

func errChannelEncryptionUnavailable() error {
	return channelErr(503, "ALERTS_ENCRYPTION_UNAVAILABLE", "未配置数据加密密钥（VANTAGE_DATA_KEY），无法保存 Webhook 通道。请配置后重启 API。")
}

func normalizeChannelName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", channelErr(400, "ALERTS_CHANNEL_VALIDATION", "通道名称不能为空。")
	}
	if !utf8.ValidString(name) || utf8.RuneCountInString(name) > maxChannelNameRunes {
		return "", channelErr(400, "ALERTS_CHANNEL_VALIDATION", "通道名称最长 64 个字符。")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || r == '\u2028' || r == '\u2029' {
			return "", channelErr(400, "ALERTS_CHANNEL_VALIDATION", "通道名称不能包含控制字符。")
		}
	}
	return name, nil
}

func normalizeChannelSecret(raw string) (string, error) {
	secret := strings.TrimSpace(raw)
	if secret == "" {
		return "", nil
	}
	if !utf8.ValidString(secret) || utf8.RuneCountInString(secret) > maxChannelSecretRunes {
		return "", channelErr(400, "ALERTS_CHANNEL_VALIDATION", "签名密钥最长 1024 个字符。")
	}
	for _, r := range secret {
		if r < 0x20 || r == 0x7f {
			return "", channelErr(400, "ALERTS_CHANNEL_VALIDATION", "签名密钥不能包含控制字符。")
		}
	}
	return secret, nil
}

// normalizeChannelURL validates a channel URL with the same safety rules as
// ALERT_WEBHOOK_URL. Error messages never include the submitted URL.
func normalizeChannelURL(raw string, required bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		if required {
			return "", channelErr(400, "ALERTS_CHANNEL_VALIDATION", "Webhook URL 不能为空。")
		}
		return "", nil
	}
	if err := config.ValidateWebhookURL(trimmed); err != nil {
		return "", channelErr(400, "ALERTS_CHANNEL_VALIDATION", err.Error())
	}
	return trimmed, nil
}

func boolToInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func channelErrIfUnique(err error) error {
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "unique constraint") {
		return errChannelNameExists()
	}
	return err
}

func (s *Service) hasChannelKey() bool { return s != nil && len(s.key) == channelKeyBytes }

func (s *Service) requireChannelKey() error {
	if s.hasChannelKey() {
		return nil
	}
	return errChannelEncryptionUnavailable()
}

// envChannelRecord returns the environment-configured channel when set.
func (s *Service) envChannelRecord() (channelRecord, bool) {
	raw := strings.TrimSpace(s.cfg.WebhookURL)
	if raw == "" {
		return channelRecord{}, false
	}
	return channelRecord{
		ID: EnvChannelID, Name: envChannelName, URL: raw, Secret: s.cfg.WebhookSecret, Enabled: true,
	}, true
}

func channelConfigView(rec channelRecord, source string, editable bool, createdAt, updatedAt *int64) ChannelConfigView {
	view := ChannelConfigView{
		ID: rec.ID, Name: rec.Name, Source: source, Type: "webhook",
		URL: redactWebhookURL(rec.URL), Enabled: rec.Enabled,
		SecretConfigured: strings.TrimSpace(rec.Secret) != "", Editable: editable,
		CreatedAt: createdAt, UpdatedAt: updatedAt,
	}
	if parsed, err := url.Parse(rec.URL); err == nil {
		view.Scheme = strings.ToLower(parsed.Scheme)
		view.Host = parsed.Host
		view.HasQuery = parsed.RawQuery != ""
	}
	return view
}

func sourceForChannelID(id string) string {
	if id == EnvChannelID {
		return ChannelSourceEnv
	}
	return ChannelSourceConfigured
}

// loadStoredChannels reads and decrypts every persisted channel. Encrypted rows
// without a usable key fail closed; plaintext is never returned or used.
func (s *Service) loadStoredChannels(ctx context.Context) ([]channelRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, url_enc, secret_enc, enabled, created_at, updated_at
		FROM alerts_channels ORDER BY created_at, rowid`)
	if err != nil {
		return nil, err
	}
	type storedRow struct {
		id, name, urlEnc string
		secretEnc        sql.NullString
		enabled          int
		createdAt        int64
		updatedAt        int64
	}
	stored := make([]storedRow, 0, 4)
	for rows.Next() {
		var row storedRow
		if err := rows.Scan(&row.id, &row.name, &row.urlEnc, &row.secretEnc, &row.enabled, &row.createdAt, &row.updatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		stored = append(stored, row)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	if len(stored) == 0 {
		return []channelRecord{}, nil
	}
	if !s.hasChannelKey() {
		return nil, errors.New("alerts: 已保存的 Webhook 渠道无法解密：未配置有效的 VANTAGE_DATA_KEY，不会回退为明文读取。")
	}
	out := make([]channelRecord, 0, len(stored))
	for _, row := range stored {
		rawURL, err := auth.DecryptSecretWithContext(row.urlEnc, s.key, channelURLContext)
		if err != nil {
			return nil, errors.New("alerts: 已保存的 Webhook 渠道无法解密：VANTAGE_DATA_KEY 不匹配或数据已损坏。")
		}
		secret := ""
		if row.secretEnc.Valid && row.secretEnc.String != "" {
			secret, err = auth.DecryptSecretWithContext(row.secretEnc.String, s.key, channelSecretContext)
			if err != nil {
				return nil, errors.New("alerts: 已保存的 Webhook 渠道无法解密：VANTAGE_DATA_KEY 不匹配或数据已损坏。")
			}
		}
		out = append(out, channelRecord{
			ID: row.id, Name: row.name, URL: rawURL, Secret: secret, Enabled: row.enabled != 0,
			CreatedAt: row.createdAt, UpdatedAt: row.updatedAt,
		})
	}
	return out, nil
}

func (s *Service) loadChannelByID(ctx context.Context, id string) (*channelRecord, error) {
	if id == "" || id == EnvChannelID || !strings.HasPrefix(id, "ch_") {
		return nil, nil
	}
	channels, err := s.loadStoredChannels(ctx)
	if err != nil {
		return nil, err
	}
	for i := range channels {
		if channels[i].ID == id {
			return &channels[i], nil
		}
	}
	return nil, nil
}

// verifyStoredChannels fails closed at startup when persisted channels cannot
// be decrypted with the configured data key.
func (s *Service) verifyStoredChannels(ctx context.Context) error {
	if _, err := s.loadStoredChannels(ctx); err != nil {
		return err
	}
	return nil
}

// activeDeliveryChannels returns the env channel (when configured) followed by
// every enabled persisted channel. Disabled and deleted channels are excluded.
func (s *Service) activeDeliveryChannels(ctx context.Context) ([]channelRecord, error) {
	out := make([]channelRecord, 0, 4)
	if env, ok := s.envChannelRecord(); ok {
		out = append(out, env)
	}
	stored, err := s.loadStoredChannels(ctx)
	if err != nil {
		return nil, err
	}
	for _, ch := range stored {
		if ch.Enabled {
			out = append(out, ch)
		}
	}
	return out, nil
}

// deliveryAvailable reports whether at least one channel would receive events.
func (s *Service) deliveryAvailable(ctx context.Context) bool {
	if s == nil {
		return false
	}
	if s.cfg.Configured() {
		return true
	}
	stored, err := s.loadStoredChannels(ctx)
	if err != nil {
		return false
	}
	for _, ch := range stored {
		if ch.Enabled {
			return true
		}
	}
	return false
}

// channelConfigViews lists the env channel (read-only, when configured) and all
// persisted channels without exposing URLs or secrets.
func (s *Service) channelConfigViews(ctx context.Context) ([]ChannelConfigView, error) {
	out := make([]ChannelConfigView, 0, 4)
	if env, ok := s.envChannelRecord(); ok {
		out = append(out, channelConfigView(env, ChannelSourceEnv, false, nil, nil))
	}
	stored, err := s.loadStoredChannels(ctx)
	if err != nil {
		return nil, err
	}
	for _, ch := range stored {
		createdAt, updatedAt := ch.CreatedAt, ch.UpdatedAt
		out = append(out, channelConfigView(ch, ChannelSourceConfigured, true, &createdAt, &updatedAt))
	}
	return out, nil
}

// ListChannels returns the admin channel list (env channel + persisted channels).
func (s *Service) ListChannels(ctx context.Context) (*ChannelListView, error) {
	if s == nil {
		return nil, errors.New("alerts: nil service")
	}
	views, err := s.channelConfigViews(ctx)
	if err != nil {
		return nil, err
	}
	return &ChannelListView{
		Channels:            views,
		EncryptionAvailable: s.hasChannelKey(),
		EnvConfigured:       s.cfg.Configured(),
	}, nil
}

// CreateChannel persists a new encrypted channel. Persistence requires a valid
// VANTAGE_DATA_KEY; URL and signing secret are stored as enc:v1 AES-GCM values.
func (s *Service) CreateChannel(ctx context.Context, input ChannelCreateInput) (*ChannelConfigView, error) {
	if s == nil {
		return nil, errors.New("alerts: nil service")
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if err := s.requireChannelKey(); err != nil {
		return nil, err
	}
	name, err := normalizeChannelName(input.Name)
	if err != nil {
		return nil, err
	}
	rawURL, err := normalizeChannelURL(input.URL, true)
	if err != nil {
		return nil, err
	}
	secret, err := normalizeChannelSecret(input.Secret)
	if err != nil {
		return nil, err
	}
	enabled := true
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	existing, err := s.loadStoredChannels(ctx)
	if err != nil {
		return nil, err
	}
	if len(existing) >= maxStoredChannels {
		return nil, channelErr(409, "ALERTS_CHANNEL_LIMIT", "最多可配置 16 个 Webhook 通道。")
	}
	for _, ch := range existing {
		if strings.EqualFold(ch.Name, name) {
			return nil, errChannelNameExists()
		}
	}
	urlEnc, err := auth.EncryptSecretWithContext(rawURL, s.key, channelURLContext)
	if err != nil {
		return nil, err
	}
	var secretArg any
	if secret != "" {
		secretEnc, err := auth.EncryptSecretWithContext(secret, s.key, channelSecretContext)
		if err != nil {
			return nil, err
		}
		secretArg = secretEnc
	}
	nowMs := s.now().UnixMilli()
	id := "ch_" + randomToken(8)
	if _, err := s.db.ExecContext(ctx, `INSERT INTO alerts_channels(id, name, url_enc, secret_enc, enabled, created_at, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?)`, id, name, urlEnc, secretArg, boolToInt(enabled), nowMs, nowMs); err != nil {
		if mapped := channelErrIfUnique(err); mapped != err {
			return nil, mapped
		}
		return nil, err
	}
	rec := channelRecord{ID: id, Name: name, URL: rawURL, Secret: secret, Enabled: enabled, CreatedAt: nowMs, UpdatedAt: nowMs}
	createdAt, updatedAt := rec.CreatedAt, rec.UpdatedAt
	view := channelConfigView(rec, ChannelSourceConfigured, true, &createdAt, &updatedAt)
	return &view, nil
}

// UpdateChannel edits a persisted channel. Omitted fields keep their stored
// values; a blank URL or secret keeps the existing encrypted value. Disabling a
// channel cancels its still-pending deliveries so it receives nothing further.
func (s *Service) UpdateChannel(ctx context.Context, id string, input ChannelUpdateInput) (*ChannelConfigView, error) {
	if s == nil {
		return nil, errors.New("alerts: nil service")
	}
	if id == EnvChannelID {
		return nil, errChannelReadOnly("修改")
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if err := s.requireChannelKey(); err != nil {
		return nil, err
	}
	rec, err := s.loadChannelByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return nil, errChannelNotFound()
	}
	all, err := s.loadStoredChannels(ctx)
	if err != nil {
		return nil, err
	}
	if input.Name != nil {
		name, err := normalizeChannelName(*input.Name)
		if err != nil {
			return nil, err
		}
		for _, other := range all {
			if other.ID != rec.ID && strings.EqualFold(other.Name, name) {
				return nil, errChannelNameExists()
			}
		}
		rec.Name = name
	}
	if input.URL != nil {
		rawURL, err := normalizeChannelURL(*input.URL, false)
		if err != nil {
			return nil, err
		}
		if rawURL != "" {
			rec.URL = rawURL
		}
	}
	clearSecret := input.ClearSecret != nil && *input.ClearSecret
	if clearSecret {
		if input.Secret != nil && strings.TrimSpace(*input.Secret) != "" {
			return nil, channelErr(400, "ALERTS_CHANNEL_VALIDATION", "不能同时设置新密钥和清除签名密钥。")
		}
		rec.Secret = ""
	} else if input.Secret != nil {
		secret, err := normalizeChannelSecret(*input.Secret)
		if err != nil {
			return nil, err
		}
		if secret != "" {
			rec.Secret = secret
		}
	}
	becameDisabled := false
	if input.Enabled != nil {
		becameDisabled = rec.Enabled && !*input.Enabled
		rec.Enabled = *input.Enabled
	}
	urlEnc, err := auth.EncryptSecretWithContext(rec.URL, s.key, channelURLContext)
	if err != nil {
		return nil, err
	}
	var secretArg any
	if rec.Secret != "" {
		secretEnc, err := auth.EncryptSecretWithContext(rec.Secret, s.key, channelSecretContext)
		if err != nil {
			return nil, err
		}
		secretArg = secretEnc
	}
	nowMs := s.now().UnixMilli()
	if _, err := s.db.ExecContext(ctx, `UPDATE alerts_channels SET name = ?, url_enc = ?, secret_enc = ?, enabled = ?, updated_at = ? WHERE id = ?`,
		rec.Name, urlEnc, secretArg, boolToInt(rec.Enabled), nowMs, rec.ID); err != nil {
		if mapped := channelErrIfUnique(err); mapped != err {
			return nil, mapped
		}
		return nil, err
	}
	rec.UpdatedAt = nowMs
	if _, err := s.db.ExecContext(ctx, `UPDATE alerts_delivery_targets SET channel_name = ? WHERE channel_id = ? AND status = 'pending'`, rec.Name, rec.ID); err != nil {
		return nil, err
	}
	if becameDisabled {
		if err := s.failPendingTargetsLocked(ctx, rec.ID, "channel disabled"); err != nil {
			return nil, err
		}
	}
	createdAt, updatedAt := rec.CreatedAt, rec.UpdatedAt
	view := channelConfigView(*rec, ChannelSourceConfigured, true, &createdAt, &updatedAt)
	return &view, nil
}

// DeleteChannel removes a persisted channel and cancels its pending deliveries.
// Historical delivery target rows keep the channel name snapshot for context.
func (s *Service) DeleteChannel(ctx context.Context, id string) error {
	if s == nil {
		return errors.New("alerts: nil service")
	}
	if id == EnvChannelID {
		return errChannelReadOnly("删除")
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if err := s.requireChannelKey(); err != nil {
		return err
	}
	rec, err := s.loadChannelByID(ctx, id)
	if err != nil {
		return err
	}
	if rec == nil {
		return errChannelNotFound()
	}
	if err := s.failPendingTargetsLocked(ctx, rec.ID, "channel deleted"); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM alerts_channels WHERE id = ?`, rec.ID)
	if err != nil {
		return err
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return errChannelNotFound()
	}
	return nil
}

// deliveryTargetRow mirrors one alerts_delivery_targets row.
type deliveryTargetRow struct {
	ChannelID     string
	ChannelName   string
	Status        string
	Attempts      int
	LastError     sql.NullString
	HTTPStatus    sql.NullInt64
	AttemptedAt   sql.NullInt64
	DeliveredAt   sql.NullInt64
	NextAttemptAt sql.NullInt64
}

// DeliveryTargetView is the per-channel state of one delivery within a
// DeliveryView. It never contains URLs or secrets.
type DeliveryTargetView struct {
	ChannelID   string  `json:"channelId"`
	ChannelName string  `json:"channelName"`
	Source      string  `json:"source"`
	Status      string  `json:"status"`
	Attempts    int     `json:"attempts"`
	LastError   *string `json:"lastError"`
	HTTPStatus  *int    `json:"httpStatus"`
	DeliveredAt *int64  `json:"deliveredAt"`
}

func scanTargetRow(row rowScanner, extra ...any) (*deliveryTargetRow, error) {
	target := &deliveryTargetRow{}
	dest := []any{&target.ChannelID, &target.ChannelName, &target.Status, &target.Attempts,
		&target.LastError, &target.HTTPStatus, &target.AttemptedAt, &target.DeliveredAt, &target.NextAttemptAt}
	dest = append(dest, extra...)
	if err := row.Scan(dest...); err != nil {
		return nil, err
	}
	return target, nil
}

func (s *Service) loadTargetRowsLocked(ctx context.Context, eventID string) ([]deliveryTargetRow, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT channel_id, channel_name, status, attempts, last_error, http_status,
		attempted_at, delivered_at, next_attempt_at FROM alerts_delivery_targets WHERE event_id = ?
		ORDER BY CASE WHEN channel_id = 'env' THEN 0 ELSE 1 END, channel_name, channel_id`, eventID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]deliveryTargetRow, 0, 4)
	for rows.Next() {
		target, err := scanTargetRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *target)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Service) loadTargetRowLocked(ctx context.Context, eventID, channelID string) (*deliveryTargetRow, string, error) {
	var payload string
	row := s.db.QueryRowContext(ctx, `SELECT t.channel_id, t.channel_name, t.status, t.attempts, t.last_error, t.http_status,
		t.attempted_at, t.delivered_at, t.next_attempt_at, d.payload_json
		FROM alerts_delivery_targets t JOIN alerts_deliveries d ON d.event_id = t.event_id
		WHERE t.event_id = ? AND t.channel_id = ?`, eventID, channelID)
	target, err := scanTargetRow(row, &payload)
	if err == sql.ErrNoRows {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	return target, payload, nil
}

func (s *Service) deliveryTargetViewsLocked(ctx context.Context, eventID string) ([]DeliveryTargetView, error) {
	targets, err := s.loadTargetRowsLocked(ctx, eventID)
	if err != nil {
		return nil, err
	}
	out := make([]DeliveryTargetView, 0, len(targets))
	for _, target := range targets {
		out = append(out, DeliveryTargetView{
			ChannelID: target.ChannelID, ChannelName: target.ChannelName, Source: sourceForChannelID(target.ChannelID),
			Status: target.Status, Attempts: target.Attempts, LastError: nullStringPtr(target.LastError),
			HTTPStatus: nullIntPtr(target.HTTPStatus), DeliveredAt: nullInt64Ptr(target.DeliveredAt),
		})
	}
	return out, nil
}

// refreshDeliveryRowLocked recomputes the aggregate alerts_deliveries row from
// its per-channel targets: pending while any target is pending, delivered when
// all targets delivered, failed when at least one target failed terminally.
func (s *Service) refreshDeliveryRowLocked(ctx context.Context, eventID string) error {
	targets, err := s.loadTargetRowsLocked(ctx, eventID)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		_, err := s.db.ExecContext(ctx, `UPDATE alerts_deliveries SET status = ?, last_error = ?, next_attempt_at = NULL
			WHERE event_id = ? AND status = 'pending'`, StatusFailed, "no delivery channel", eventID)
		return err
	}
	pending, failed, attempts := 0, 0, 0
	var nextPending sql.NullInt64
	for i := range targets {
		target := &targets[i]
		if target.Attempts > attempts {
			attempts = target.Attempts
		}
		switch target.Status {
		case StatusPending:
			pending++
			if target.NextAttemptAt.Valid && (!nextPending.Valid || target.NextAttemptAt.Int64 < nextPending.Int64) {
				nextPending = target.NextAttemptAt
			}
		case StatusFailed:
			failed++
		}
	}
	status := StatusDelivered
	if pending > 0 {
		status = StatusPending
	} else if failed > 0 {
		status = StatusFailed
	}
	pick := func(want string) *deliveryTargetRow {
		var best *deliveryTargetRow
		for i := range targets {
			target := &targets[i]
			if target.Status != want {
				continue
			}
			if best == nil {
				best = target
				continue
			}
			switch {
			case target.AttemptedAt.Valid && (!best.AttemptedAt.Valid || target.AttemptedAt.Int64 > best.AttemptedAt.Int64):
				best = target
			case !target.AttemptedAt.Valid && !best.AttemptedAt.Valid && target.ChannelID < best.ChannelID:
				best = target
			}
		}
		return best
	}
	var rep *deliveryTargetRow
	switch status {
	case StatusPending:
		rep = pick(StatusPending)
	case StatusFailed:
		rep = pick(StatusFailed)
		if rep == nil {
			rep = pick(StatusDelivered)
		}
	default:
		rep = pick(StatusDelivered)
	}
	if rep == nil {
		rep = &targets[0]
	}
	var lastError sql.NullString
	var httpStatus, attemptedAt sql.NullInt64
	if rep != nil {
		lastError, httpStatus, attemptedAt = rep.LastError, rep.HTTPStatus, rep.AttemptedAt
	}
	var deliveredAt sql.NullInt64
	if status == StatusDelivered {
		lastError = sql.NullString{}
		for i := range targets {
			target := &targets[i]
			if target.DeliveredAt.Valid && (!deliveredAt.Valid || target.DeliveredAt.Int64 > deliveredAt.Int64) {
				deliveredAt = target.DeliveredAt
			}
		}
	}
	nextAttemptAt := sql.NullInt64{}
	if status == StatusPending {
		nextAttemptAt = nextPending
	}
	_, err = s.db.ExecContext(ctx, `UPDATE alerts_deliveries SET status = ?, attempts = ?, last_error = ?, http_status = ?,
		attempted_at = ?, delivered_at = ?, next_attempt_at = ? WHERE event_id = ?`,
		status, attempts, lastError, httpStatus, attemptedAt, deliveredAt, nextAttemptAt, eventID)
	return err
}

// failPendingTargetsLocked marks every pending target of a disabled/deleted
// channel as terminally failed and refreshes the affected aggregate rows.
func (s *Service) failPendingTargetsLocked(ctx context.Context, channelID, reason string) error {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT event_id FROM alerts_delivery_targets WHERE channel_id = ? AND status = 'pending'`, channelID)
	if err != nil {
		return err
	}
	eventIDs := make([]string, 0, 8)
	for rows.Next() {
		var eventID string
		if err := rows.Scan(&eventID); err != nil {
			rows.Close()
			return err
		}
		eventIDs = append(eventIDs, eventID)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if len(eventIDs) == 0 {
		return nil
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE alerts_delivery_targets SET status = ?, last_error = ?, next_attempt_at = NULL
		WHERE channel_id = ? AND status = 'pending'`, StatusFailed, reason, channelID); err != nil {
		return err
	}
	for _, eventID := range eventIDs {
		if err := s.refreshDeliveryRowLocked(ctx, eventID); err != nil {
			return err
		}
	}
	return nil
}

// adoptLegacyPendingLocked gives pending alerts_deliveries rows created before
// per-channel targets existed a target for every active channel, preserving the
// env target's attempt count and due time so upgrades keep the old retry state.
func (s *Service) adoptLegacyPendingLocked(ctx context.Context, channels []channelRecord) error {
	rows, err := s.db.QueryContext(ctx, `SELECT d.event_id, d.attempts, d.created_at, d.next_attempt_at
		FROM alerts_deliveries d
		WHERE d.status = 'pending' AND NOT EXISTS (SELECT 1 FROM alerts_delivery_targets t WHERE t.event_id = d.event_id)`)
	if err != nil {
		return err
	}
	type legacyPending struct {
		eventID     string
		attempts    int
		createdAt   int64
		nextAttempt sql.NullInt64
	}
	legacy := make([]legacyPending, 0, 8)
	for rows.Next() {
		var item legacyPending
		if err := rows.Scan(&item.eventID, &item.attempts, &item.createdAt, &item.nextAttempt); err != nil {
			rows.Close()
			return err
		}
		legacy = append(legacy, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if len(legacy) == 0 {
		return nil
	}
	due := func(item legacyPending) int64 {
		if item.nextAttempt.Valid {
			return item.nextAttempt.Int64
		}
		return item.createdAt
	}
	for _, item := range legacy {
		for _, ch := range channels {
			attempts := 0
			if ch.ID == EnvChannelID {
				attempts = item.attempts
			}
			if _, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO alerts_delivery_targets(
				event_id, channel_id, channel_name, status, attempts, next_attempt_at
			) VALUES(?, ?, ?, 'pending', ?, ?)`, item.eventID, ch.ID, ch.Name, attempts, due(item)); err != nil {
				return err
			}
		}
	}
	return nil
}
