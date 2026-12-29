package alerts

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

// Severity values ordered info < warning < critical.
const (
	SeverityInfo     = "info"
	SeverityWarning  = "warning"
	SeverityCritical = "critical"
)

// Delivery statuses persisted in alerts_deliveries.
const (
	StatusPending   = "pending"
	StatusDelivered = "delivered"
	StatusFailed    = "failed"
)

func severityRank(value string) int {
	switch value {
	case SeverityInfo:
		return 0
	case SeverityWarning:
		return 1
	case SeverityCritical:
		return 2
	default:
		return -1
	}
}

func severityAtLeast(severity, minimum string) bool {
	minRank := severityRank(minimum)
	return minRank >= 0 && severityRank(severity) >= minRank
}

// StoredEvent is the exact JSON payload POSTed to the webhook and persisted in
// alerts_deliveries.payload_json for retries. Retries reuse the same id and
// timestamp; only the X-Vantage-Timestamp signature header changes per attempt.
type StoredEvent struct {
	ID        string         `json:"id"`
	Event     string         `json:"event"`
	Severity  string         `json:"severity"`
	Title     string         `json:"title"`
	Message   string         `json:"message"`
	Instance  string         `json:"instance"`
	Hostname  string         `json:"hostname"`
	Timestamp int64          `json:"timestamp"`
	Metadata  map[string]any `json:"metadata"`
}

// signatureHeaders builds the webhook request headers. When secret is non-empty
// the body is signed as HMAC-SHA256(secret, "<unix-seconds>.<raw-body>").
func signatureHeaders(secret, eventID string, at time.Time, body []byte) map[string]string {
	timestamp := strconv.FormatInt(at.Unix(), 10)
	headers := map[string]string{
		"Content-Type":        "application/json",
		"User-Agent":          "vantage-alerts/1.0",
		"X-Vantage-Event":     eventID,
		"X-Vantage-Timestamp": timestamp,
	}
	if secret != "" {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(timestamp))
		mac.Write([]byte("."))
		mac.Write(body)
		headers["X-Vantage-Signature"] = "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}
	return headers
}

func randomToken(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return hex.EncodeToString(buf)
}

// redactWebhookURL keeps only scheme://host so webhook path tokens and query
// credentials are never exposed through the status API or logs.
func redactWebhookURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	idx := strings.Index(raw, "://")
	if idx < 0 {
		return "（无效 URL）"
	}
	scheme := strings.ToLower(raw[:idx])
	rest := raw[idx+3:]
	if slash := strings.IndexAny(rest, "/?#"); slash >= 0 {
		rest = rest[:slash]
	}
	if rest == "" {
		return "（无效 URL）"
	}
	return scheme + "://" + rest + "/…"
}
